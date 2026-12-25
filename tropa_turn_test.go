package libv2ray

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTurnParamsDefaultsAndErrors(t *testing.T) {
	p := TropaTurnParams{Server: "89.19.220.75:56020", CacheDir: "/x"}
	if err := p.normalize(); err != nil {
		t.Fatal(err)
	}
	if p.Mode != "srtp" || p.Conns != 30 || p.Listen != "127.0.0.1:51820" || p.BootstrapTimeoutMs != 120000 {
		t.Fatalf("defaults: %+v", p)
	}
	cfg := p.proxyConfig("https://calls.myteam.mail.ru/join/abc")
	if !cfg.UseSrtp || cfg.UseDTLS || cfg.GOMAXPROCS != -1 || cfg.NumConns != 30 || cfg.CredCachePath != filepath.Join("/x", "creds-pool.json") {
		t.Fatalf("proxy config: %+v", cfg)
	}
	bad := []TropaTurnParams{
		{CacheDir: "/x"},
		{Server: "nohostport", CacheDir: "/x"},
		{Server: "a:1"},
		{Server: "a:1", CacheDir: "/x", Mode: "wrap"},
		{Server: "a:1", CacheDir: "/x", Listen: "bad"},
		{Server: "a:1", CacheDir: "/x", Relays: []string{"r"}},
	}
	for i, b := range bad {
		if err := b.normalize(); err == nil {
			t.Errorf("case %d: no error for %+v", i, b)
		}
	}
}

func TestTurnLogRingKeepsTheTailAndCountsSeq(t *testing.T) {
	r := &tropaTurnLogRing{}
	for i := 0; i < tropaTurnLogKeep+5; i++ {
		fmt.Fprintf(r, "line %d\n", i)
	}
	lines, next := r.since(0)
	if next != tropaTurnLogKeep+5 || len(lines) != tropaTurnLogKeep || lines[0] != "line 5" {
		t.Fatalf("next %d, %d lines, first %q", next, len(lines), lines[0])
	}
	r.Write([]byte("a\nb\n"))
	lines, next2 := r.since(next)
	if next2 != next+2 || strings.Join(lines, ",") != "a,b" {
		t.Fatalf("since: %v %d", lines, next2)
	}
	if lines, _ := r.since(next2 + 10); len(lines) != 0 {
		t.Fatalf("future seq: %v", lines)
	}
}

type fakePipe struct {
	sent chan []byte
	recv chan []byte
	stop chan struct{}
}

func newFakePipe() *fakePipe {
	return &fakePipe{sent: make(chan []byte, 8), recv: make(chan []byte, 8), stop: make(chan struct{})}
}

func (f *fakePipe) SendPacket(b []byte) error {
	f.sent <- append([]byte(nil), b...)
	return nil
}

func (f *fakePipe) ReceivePacketUntil(done <-chan struct{}, buf []byte) (int, error) {
	select {
	case b := <-f.recv:
		return copy(buf, b), nil
	case <-done:
		return 0, net.ErrClosed
	case <-f.stop:
		return 0, errors.New("stopped")
	}
}

func freeUDP(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := pc.LocalAddr().String()
	pc.Close()
	return a
}

func TestTurnRelayCarriesDatagramsBothWaysAndFreesThePort(t *testing.T) {
	addr := freeUDP(t)
	r, err := newTropaTurnRelay(addr, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// No pipe yet: dropped, counted.
	c.Write(wgInit(nil))
	deadline := time.Now().Add(2 * time.Second)
	for r.drop.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.drop.Load() != 1 {
		t.Fatalf("drop = %d", r.drop.Load())
	}

	f := newFakePipe()
	r.attach(f)
	c.Write([]byte("wg-data")) // from the pinned address: anything passes
	select {
	case b := <-f.sent:
		if string(b) != "wg-data" {
			t.Fatalf("up: %q", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("uplink datagram lost")
	}
	f.recv <- []byte("wg-response")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "wg-response" {
		t.Fatalf("down: %q %v", buf[:n], err)
	}

	r.close()
	r.close()               // idempotent
	r.attach(newFakePipe()) // after close: ignored, no goroutine
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("port not freed: %v", err)
	}
	pc.Close()
}

func TestTurnStartStopStatus(t *testing.T) {
	old := tropaTurnRunner
	defer func() { tropaTurnRunner = old }()
	entered := make(chan struct{}, 1)
	tropaTurnRunner = func(s *tropaTurnSession) {
		s.set("bootstrap", "")
		entered <- struct{}{}
		<-s.stop
	}

	if err := TropaTurnStart("{"); err == nil {
		t.Fatal("bad json accepted")
	}
	if err := TropaTurnStart(`{"server":"a:1"}`); err == nil {
		t.Fatal("missing cache_dir accepted")
	}
	if got := TropaTurnStatus(); !strings.Contains(got, `"state":"stopped"`) {
		t.Fatalf("idle status %s", got)
	}

	addr := freeUDP(t)
	dir := filepath.Join(t.TempDir(), "turn")
	params := fmt.Sprintf(`{"server":"127.0.0.1:9","listen":%q,"cache_dir":%q}`, addr, dir)
	if err := TropaTurnStart(params); err != nil {
		t.Fatal(err)
	}
	<-entered
	var st tropaTurnStatus
	if err := json.Unmarshal([]byte(TropaTurnStatus()), &st); err != nil {
		t.Fatal(err)
	}
	if st.State != "bootstrap" || st.Mode != "srtp" || st.Listen != addr || st.LinkReady {
		t.Fatalf("status %+v", st)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("cache dir not made: %v", err)
	}
	// A second start replaces the first on the same port.
	if err := TropaTurnStart(params); err != nil {
		t.Fatalf("restart: %v", err)
	}
	<-entered
	TropaTurnStop()
	TropaTurnStop()
	if got := TropaTurnStatus(); !strings.Contains(got, `"state":"stopped"`) {
		t.Fatalf("after stop %s", got)
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("port not freed: %v", err)
	}
	pc.Close()
	TropaTurnNetworkChanged() // no session: no-op
	if !strings.Contains(TropaTurnLogs(0), "tropa-turn: stopped") {
		t.Fatalf("logs: %s", TropaTurnLogs(0))
	}
}

func TestTurnLinkGivenCachedNew(t *testing.T) {
	old := tropaTurnCreateLink
	defer func() { tropaTurnCreateLink = old }()
	calls := 0
	tropaTurnCreateLink = func() (string, error) {
		calls++
		return fmt.Sprintf("https://calls.myteam.mail.ru/join/n%d", calls), nil
	}
	dir := t.TempDir()
	s := &tropaTurnSession{params: TropaTurnParams{CacheDir: dir, Link: "https://vk.com/call/join/given"}}
	if l, src, _ := s.resolveLink(false); src != "given" || !strings.HasSuffix(l, "given") || calls != 0 {
		t.Fatalf("given: %s %s %d", l, src, calls)
	}
	s.params.Link = ""
	if l, src, _ := s.resolveLink(false); src != "new" || !strings.HasSuffix(l, "n1") {
		t.Fatalf("first: %s %s", l, src)
	}
	if fi, err := os.Stat(filepath.Join(dir, tropaTurnLinkFile)); err != nil || (fi.Mode().Perm()&0o077) != 0 {
		t.Fatalf("cache file: %v %v", fi, err)
	}
	if l, src, _ := s.resolveLink(false); src != "cache" || !strings.HasSuffix(l, "n1") || calls != 1 {
		t.Fatalf("cached: %s %s %d", l, src, calls)
	}
	if l, src, _ := s.resolveLink(true); src != "new" || !strings.HasSuffix(l, "n2") {
		t.Fatalf("forced: %s %s", l, src)
	}
	tropaTurnCreateLink = func() (string, error) { return "", errors.New("captcha") }
	if _, _, err := s.resolveLink(true); err == nil || !strings.Contains(err.Error(), "captcha") {
		t.Fatalf("error not passed: %v", err)
	}
}
