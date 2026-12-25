package libv2ray

// Tests of the review fixes (task 30a): the core stopped after a failed bootstrap, the last
// guest failure reset by Start, the bridge pinned to Xray's address, a loopback-only listen,
// captcha answers bound to their id, Status not waiting for a Stop.

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
	"golang.org/x/crypto/blake2s"
)

// wgInit is a WireGuard handshake initiation; with peerKey its mac1 is made for that key,
// without one mac1 is random.
func wgInit(peerKey []byte) []byte {
	b := make([]byte, tropaTurnWGInitLen)
	_, _ = rand.Read(b)
	b[0], b[1], b[2], b[3] = 1, 0, 0, 0
	if peerKey != nil {
		m, _ := blake2s.New128(tropaTurnMac1Key(peerKey))
		m.Write(b[:tropaTurnWGMac1At])
		copy(b[tropaTurnWGMac1At:], m.Sum(nil))
	}
	return b
}

func readUDP(c net.Conn, wait time.Duration) (string, error) {
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	return string(buf[:n]), err
}

func dialUDP(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func expectSent(t *testing.T, f *fakePipe, what string) []byte {
	t.Helper()
	select {
	case b := <-f.sent:
		return b
	case <-time.After(2 * time.Second):
		t.Fatalf("%s: not passed to the proxy", what)
		return nil
	}
}

// Review 29a p. 3: another app writing to the loopback port neither takes the downlink nor
// reaches the server; Xray restarted on a new port is taken by its handshake.
func TestTurnRelayPinsXrayAddress(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	addr := freeUDP(t)
	r, err := newTropaTurnRelay(addr, 0, tropaTurnMac1Key(key))
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	f := newFakePipe()
	r.attach(f)

	xray := dialUDP(t, addr)
	xray.Write([]byte("data before any handshake"))
	xray.Write(wgInit(key))
	if b := expectSent(t, f, "Xray's handshake"); len(b) != tropaTurnWGInitLen {
		t.Fatalf("passed %d bytes", len(b))
	}
	xray.Write([]byte("wg-data"))
	if b := expectSent(t, f, "Xray's data"); string(b) != "wg-data" {
		t.Fatalf("passed %q", b)
	}

	evil := dialUDP(t, addr)
	evil.Write([]byte("junk"))
	evil.Write(wgInit(nil)) // the shape of a handshake, mac1 not for the key
	waitFor(t, "the foreign datagrams counted", func() bool { return r.foreign.Load() == 3 })
	select {
	case b := <-f.sent:
		t.Fatalf("a foreign datagram reached the proxy: %q", b)
	default:
	}
	f.recv <- []byte("down-1")
	if got, err := readUDP(xray, 2*time.Second); err != nil || got != "down-1" {
		t.Fatalf("Xray got %q %v", got, err)
	}
	if got, err := readUDP(evil, 200*time.Millisecond); err == nil {
		t.Fatalf("the other app got the downlink: %q", got)
	}

	// Xray restarts: a new source port, its first datagram is a handshake.
	xray2 := dialUDP(t, addr)
	xray2.Write(wgInit(key))
	expectSent(t, f, "the new Xray's handshake")
	f.recv <- []byte("down-2")
	if got, err := readUDP(xray2, 2*time.Second); err != nil || got != "down-2" {
		t.Fatalf("the new Xray got %q %v", got, err)
	}
}

// Without peer_public_key any handshake initiation moves the pin, other datagrams do not.
func TestTurnRelayWithoutKeyTakesAHandshakeOnly(t *testing.T) {
	addr := freeUDP(t)
	r, err := newTropaTurnRelay(addr, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	f := newFakePipe()
	r.attach(f)
	xray := dialUDP(t, addr)
	xray.Write(wgInit(nil))
	expectSent(t, f, "the handshake")
	evil := dialUDP(t, addr)
	evil.Write(make([]byte, tropaTurnWGInitLen)) // type 0
	evil.Write([]byte{1, 0, 0, 0, 'x'})          // type 1, a wrong length
	waitFor(t, "the foreign datagrams counted", func() bool { return r.foreign.Load() == 2 })
	f.recv <- []byte("down")
	if got, err := readUDP(xray, 2*time.Second); err != nil || got != "down" {
		t.Fatalf("Xray got %q %v", got, err)
	}
}

// Review 29a p. 4: listen only on loopback; peer_public_key checked.
func TestTurnParamsListenLoopbackAndPeerKey(t *testing.T) {
	for _, l := range []string{"0.0.0.0:51820", "192.168.1.5:51820", "[::]:1", "localhost:1", ":51820"} {
		p := TropaTurnParams{Server: "a:1", CacheDir: "x", Listen: l}
		if err := p.normalize(); err == nil {
			t.Errorf("listen %q accepted", l)
		}
	}
	for _, l := range []string{"127.0.0.1:51820", "127.0.0.2:1", "[::1]:1"} {
		p := TropaTurnParams{Server: "a:1", CacheDir: "x", Listen: l}
		if err := p.normalize(); err != nil {
			t.Errorf("listen %q: %v", l, err)
		}
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	p := TropaTurnParams{Server: "a:1", CacheDir: "x", PeerPublicKey: base64.StdEncoding.EncodeToString(key)}
	if err := p.normalize(); err != nil || string(p.mac1Key) != string(tropaTurnMac1Key(key)) {
		t.Fatalf("a good key: %v", err)
	}
	for _, k := range []string{"not base64!", base64.StdEncoding.EncodeToString(key[:31])} {
		p := TropaTurnParams{Server: "a:1", CacheDir: "x", PeerPublicKey: k}
		if err := p.normalize(); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
}

type fakeCore struct {
	fakePipe
	boot    error
	stopped atomic.Bool
}

func (c *fakeCore) Start() error                        { return nil }
func (c *fakeCore) WaitBootstrap(time.Duration) error   { return c.boot }
func (c *fakeCore) StopWithTimeout(time.Duration)       { c.stopped.Store(true) }
func (c *fakeCore) GetStats() proxy.Stats               { return proxy.Stats{} }
func (c *fakeCore) OnPathChange()                       {}
func (c *fakeCore) OnPathUp()                           {}
func (c *fakeCore) ReceivePacketUntil(done <-chan struct{}, buf []byte) (int, error) {
	<-done
	return 0, net.ErrClosed
}

// withFakeCores runs the real session body over fake cores that fail the bootstrap.
func withFakeCores(t *testing.T) func() []*fakeCore {
	t.Helper()
	oldR, oldC, oldN := tropaTurnRunner, tropaTurnCreateLink, tropaTurnNewCore
	var mu sync.Mutex
	var cores []*fakeCore
	tropaTurnRunner = (*tropaTurnSession).run
	tropaTurnCreateLink = func() (string, error) { return "https://calls.myteam.mail.ru/join/fresh", nil }
	tropaTurnNewCore = func(proxy.Config) tropaTurnCore {
		c := &fakeCore{fakePipe: *newFakePipe(), boot: errors.New("no live connection")}
		mu.Lock()
		cores = append(cores, c)
		mu.Unlock()
		return c
	}
	t.Cleanup(func() {
		TropaTurnStop()
		tropaTurnRunner, tropaTurnCreateLink, tropaTurnNewCore = oldR, oldC, oldN
	})
	return func() []*fakeCore {
		mu.Lock()
		defer mu.Unlock()
		return append([]*fakeCore(nil), cores...)
	}
}

// Review 29a p. 1: a failed bootstrap stops the core whatever the link's source.
func TestTurnFailedBootstrapStopsTheCore(t *testing.T) {
	cases := []struct {
		name, extra string
		cores       int
	}{
		{"given", `,"link":"https://calls.myteam.mail.ru/join/given"`, 1},
		{"new", ``, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cores := withFakeCores(t)
			startTurn(t, c.extra)
			waitFor(t, "the error", func() bool { return turnStatus(t).State == "error" })
			s := tropaTurnLive.Load()
			waitFor(t, "the session ended", func() bool {
				select {
				case <-s.ended:
					return true
				default:
					return false
				}
			})
			got := cores()
			if len(got) != c.cores {
				t.Fatalf("%d cores made", len(got))
			}
			for i, k := range got {
				if !k.stopped.Load() {
					t.Errorf("core %d left running", i)
				}
			}
			s.mu.Lock()
			px := s.px
			s.mu.Unlock()
			if px != nil {
				t.Error("the session still holds the core")
			}
		})
	}
	// A cached link: the first core is stopped, a fresh link's core too.
	t.Run("cache", func(t *testing.T) {
		cores := withFakeCores(t)
		dir := t.TempDir()
		if err := tropaTurnSaveLink(dir, "https://calls.myteam.mail.ru/join/cached"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(TropaTurnStop)
		if err := TropaTurnStart(`{"server":"127.0.0.1:56000","listen":"` + freeUDP(t) + `","cache_dir":"` + jsonEsc(dir) + `"}`); err != nil {
			t.Fatal(err)
		}
		s := tropaTurnLive.Load()
		waitFor(t, "the session ended", func() bool {
			select {
			case <-s.ended:
				return true
			default:
				return false
			}
		})
		got := cores()
		if len(got) != 2 || !got[0].stopped.Load() || !got[1].stopped.Load() {
			t.Fatalf("cores %d, stopped %v", len(got), func() []bool {
				var b []bool
				for _, k := range got {
					b = append(b, k.stopped.Load())
				}
				return b
			}())
		}
	})
}

func jsonEsc(s string) string {
	out := ""
	for _, r := range s {
		if r == '\\' || r == '"' {
			out += "\\"
		}
		out += string(r)
	}
	return out
}

// Review 29a p. 2: every Start forgets the last guest failure of the core.
func TestTurnStartResetsTheLastMintError(t *testing.T) {
	withFakes(t, func() (string, error) { return "https://calls.myteam.mail.ru/join/abc", nil })
	old := tropaTurnResetMint
	var n atomic.Int32
	tropaTurnResetMint = func() { n.Add(1); old() }
	t.Cleanup(func() { tropaTurnResetMint = old })
	startTurn(t, "")
	startTurn(t, "")
	if n.Load() != 2 {
		t.Fatalf("reset %d times for 2 starts", n.Load())
	}
	if proxy.LastWorkspaceMintError() != nil {
		t.Fatal("a mint failure kept after Start")
	}
}

// Review 29a p. 5: an answer to a captcha that timed out does not reach the next one.
func TestTurnCaptchaAnswerBoundToItsID(t *testing.T) {
	second := make(chan error, 1)
	withFakes(t, func() (string, error) {
		if _, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "a", RedirectURI: "https://id.vk.ru/a"}, 300*time.Millisecond); err == nil {
			return "", errors.New("the first captcha was answered")
		}
		_, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "b", RedirectURI: "https://id.vk.ru/b"}, 5*time.Second)
		second <- err
		return "https://calls.myteam.mail.ru/join/abc", err
	})
	startTurn(t, "")
	waitFor(t, "captcha a", func() bool { c := turnStatus(t).Captcha; return c != nil && c.Step == "a" })
	idA := capID(t)
	waitFor(t, "captcha b", func() bool { c := turnStatus(t).Captcha; return c != nil && c.Step == "b" })
	idB := capID(t)
	if idA == idB {
		t.Fatalf("the same id %d for two captchas", idA)
	}
	if err := TropaTurnSolveCaptcha(idA, "late answer to a"); !errors.Is(err, errTropaTurnOtherCaptcha) {
		t.Fatalf("a stale answer: %v", err)
	}
	if err := TropaTurnRefuseCaptcha(idA); !errors.Is(err, errTropaTurnOtherCaptcha) {
		t.Fatalf("a stale refusal: %v", err)
	}
	if c := turnStatus(t).Captcha; c == nil || c.ID != idB {
		t.Fatalf("captcha b is no longer waiting: %+v", c)
	}
	if err := TropaTurnSolveCaptcha(idB, "TOKEN"); err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
}

// Review 29a p. 6: Status and NetworkChanged answer at once while a Stop waits for the session.
func TestTurnStatusDoesNotWaitForStop(t *testing.T) {
	old := tropaTurnRunner
	t.Cleanup(func() { tropaTurnRunner = old })
	entered := make(chan struct{}, 1)
	tropaTurnRunner = func(s *tropaTurnSession) {
		s.set("up", "")
		entered <- struct{}{}
		<-s.stop
		time.Sleep(1500 * time.Millisecond) // a slow shutdown
	}
	startTurn(t, "")
	<-entered
	stopped := make(chan struct{})
	go func() { TropaTurnStop(); close(stopped) }()
	time.Sleep(200 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("Stop did not wait for the session")
	default:
	}
	start := time.Now()
	st := turnStatus(t)
	TropaTurnNetworkChanged()
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Fatalf("Status and NetworkChanged waited %s for the Stop", d)
	}
	if st.State != "stopped" {
		t.Errorf("state %q while stopping", st.State)
	}
	<-stopped
}
