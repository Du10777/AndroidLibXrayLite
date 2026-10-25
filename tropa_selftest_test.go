package libv2ray

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	corectx "github.com/xtls/xray-core/common/ctx"
	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

func TestPatternStartsWithTheSeedHash(t *testing.T) {
	want := sha256.Sum256(append([]byte(tropaPatternSeed), 0, 0, 0, 0, 0, 0, 0, 0))
	got := tropaPattern()
	if len(got) != tropaPatternSize {
		t.Fatalf("size %d", len(got))
	}
	if string(got[:32]) != string(want[:]) {
		t.Fatalf("first block differs")
	}
	second := sha256.Sum256(append([]byte(tropaPatternSeed), 0, 0, 0, 0, 0, 0, 0, 1))
	if string(got[32:64]) != string(second[:]) {
		t.Fatalf("second block differs")
	}
}

func TestVerifierAcceptsTheStreamAcrossBlocksAndCatchesOtherBytes(t *testing.T) {
	stream := append(append([]byte{}, tropaPattern()...), tropaPattern()[:1000]...)
	v := &tropaVerifier{}
	for i := 0; i < len(stream); i += 7000 {
		end := i + 7000
		if end > len(stream) {
			end = len(stream)
		}
		if _, err := v.Write(stream[i:end]); err != nil {
			t.Fatalf("at %d: %v", i, err)
		}
	}
	if v.offset != int64(len(stream)) {
		t.Fatalf("offset %d", v.offset)
	}
	broken := append([]byte{}, tropaPattern()[:5000]...)
	broken[4000] ^= 1
	v = &tropaVerifier{}
	if _, err := v.Write(broken); err == nil || !v.mismatch {
		t.Fatalf("a changed byte passed")
	}
}

func TestPatternReaderStopsAtTheLimit(t *testing.T) {
	r := &tropaPatternReader{limit: 200000, duration: time.Minute}
	data, err := io.ReadAll(r)
	if err != nil || len(data) != 200000 {
		t.Fatalf("%d bytes, %v", len(data), err)
	}
	v := &tropaVerifier{}
	if _, err := v.Write(data); err != nil {
		t.Fatalf("not the stream: %v", err)
	}
}

func TestTapCountsRoutedAndFailedConnections(t *testing.T) {
	tap := &tropaLogTap{sessions: map[uint32]string{}, counters: map[string]*tropaNodeCounter{}}
	tap.observe("[101] app/dispatcher: taking detour [proxy-1] for [tcp:example.com:443]")
	tap.observe("[102] app/dispatcher: Hit route rule: [r1] so taking detour [proxy-2] for [tcp:example.org:443]")
	tap.observe("[103] app/dispatcher: taking platform initialized detour [proxy-1] for [tcp:selftest.tropa.internal:80]")
	tap.observe("[101] app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination")
	tap.observe("[101] app/proxyman/outbound: failed to process outbound traffic > again")
	tap.observe("[103] app/proxyman/outbound: failed to process outbound traffic > probe")
	tap.observe("app/dispatcher: taking detour [proxy-9] for [tcp:x:1]")
	if c := tap.counters["proxy-1"]; c == nil || c.Conns != 1 || c.Fails != 1 {
		t.Fatalf("proxy-1: %+v", c)
	}
	if c := tap.counters["proxy-2"]; c == nil || c.Conns != 1 || c.Fails != 0 {
		t.Fatalf("proxy-2: %+v", c)
	}
	if tap.counters["proxy-9"] != nil {
		t.Fatalf("a message without a session counted")
	}
}

func TestTapForgetsOldSessions(t *testing.T) {
	tap := &tropaLogTap{sessions: map[uint32]string{}, counters: map[string]*tropaNodeCounter{}}
	for i := 1; i <= tropaSessionMemory+10; i++ {
		tap.routed(uint32(i), "p")
	}
	if len(tap.sessions) != tropaSessionMemory {
		t.Fatalf("%d sessions kept", len(tap.sessions))
	}
	tap.failed(1)
	tap.failed(uint32(tropaSessionMemory + 10))
	if tap.counters["p"].Fails != 1 {
		t.Fatalf("fails %d", tap.counters["p"].Fails)
	}
}

// selfTestServer answers like the node's self-test service: GET → the stream (?bytes=N),
// POST → {"bytes":…,"ms":…} of the body it read.
func selfTestServer(t *testing.T, mutate bool) (string, func()) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			start := time.Now()
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprintf(w, `{"bytes":%d,"ms":%d}`, n, time.Since(start).Milliseconds()+1)
			return
		}
		size := int64(tropaPatternSize)
		if v := r.URL.Query().Get("bytes"); v != "" {
			size, _ = strconv.ParseInt(v, 10, 64)
		}
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Tropa-Gateway", "203.0.113.1")
		w.Header().Set("Tropa-Exit", "%D0%92%D0%B0%D1%80%D1%88%D0%B0%D0%B2%D0%B0")
		w.Header().Set("X-Other", "not passed on")
		data, _ := io.ReadAll(&tropaPatternReader{limit: size, duration: time.Hour})
		if mutate {
			data[70000] ^= 0xff
		}
		w.Write(data)
	})
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	return listener.Addr().String(), func() { server.Close() }
}

// startCore runs a core whose outbound "node" sends everything to addr, like the node's rule for
// selftest.tropa.internal does.
func startCore(t *testing.T, addr string) *core.Instance {
	config := fmt.Sprintf(`{"log":{"loglevel":"warning"},"outbounds":[{"tag":"node","protocol":"freedom","settings":{"redirect":"%s"}}]}`, addr)
	parsed, err := coreserial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst
}

func TestSelfTestThroughAForcedOutbound(t *testing.T) {
	addr, stop := selfTestServer(t, false)
	defer stop()
	inst := startCore(t, addr)
	defer inst.Close()

	result := tropaSelfTest(inst, "node", "http://selftest.tropa.internal/?bytes=131072", 5000, 131072)
	if !result.Verified || !result.Complete || result.Bytes != 131072 || result.Error != "" || result.Gateway != "203.0.113.1" {
		t.Fatalf("%+v", result)
	}
	if result.Tropa["Tropa-Exit"] != "%D0%92%D0%B0%D1%80%D1%88%D0%B0%D0%B2%D0%B0" || result.Tropa["Tropa-Gateway"] != "203.0.113.1" || len(result.Tropa) != 2 {
		t.Fatalf("tropa headers %+v", result.Tropa)
	}
	data, _ := json.Marshal(result)
	if !strings.Contains(string(data), `"verified":true`) || !strings.Contains(string(data), `"gateway":"203.0.113.1"`) {
		t.Fatalf("json %s", data)
	}

	speed := tropaDownloadTest(inst, "node", "http://selftest.tropa.internal/?bytes=33554432", 300, 33554432)
	if !speed.OK || speed.Bytes <= 0 || speed.Ms <= 0 {
		t.Fatalf("download %+v", speed)
	}
	up := tropaUploadTest(inst, "node", "http://selftest.tropa.internal/upload", 300, 8<<20)
	if !up.OK || up.Bytes <= 0 {
		t.Fatalf("upload %+v", up)
	}
}

func TestSelfTestCatchesOtherContent(t *testing.T) {
	addr, stop := selfTestServer(t, true)
	defer stop()
	inst := startCore(t, addr)
	defer inst.Close()

	result := tropaSelfTest(inst, "node", "http://selftest.tropa.internal/", 5000, 131072)
	if result.Verified || result.Complete || result.Bytes >= 70000 || !strings.Contains(result.Error, "unexpected content") {
		t.Fatalf("%+v", result)
	}
}

func TestNodeCountersSeeFailedConnectionsOfTheCore(t *testing.T) {
	// A port nobody listens on: every connection through "dead" fails.
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := listener.Addr().String()
	listener.Close()
	addr, stop := selfTestServer(t, false)
	defer stop()
	config := fmt.Sprintf(`{"log":{"loglevel":"warning"},
		"outbounds":[{"tag":"dead","protocol":"freedom","settings":{"redirect":"%s"}},
		             {"tag":"node","protocol":"freedom","settings":{"redirect":"%s"}}],
		"routing":{"rules":[{"type":"field","domain":["full:alive.test"],"outboundTag":"node"}]}}`, closed, addr)
	parsed, err := coreserial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	x := &CoreController{coreInstance: inst}
	x.TropaNodeCounters()
	// Routed by the core, not forced (the default route = first outbound, and a rule), with a
	// session id in the context as connections from the inbounds have.
	get := func(host string) int64 {
		ctx := corectx.ContextWithID(context.Background(), session.NewID())
		conn, err := core.Dial(ctx, inst, corenet.TCPDestination(corenet.DomainAddress(host), 80))
		if err != nil {
			return -1
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
		n, _ := io.Copy(io.Discard, conn)
		return n
	}
	get("dead.test")
	get("dead.test")
	if n := get("alive.test"); n < 131072 {
		t.Fatalf("alive: %d bytes", n)
	}
	var counters map[string]tropaNodeCounter
	deadline := time.Now().Add(3 * time.Second)
	for {
		json.Unmarshal([]byte(x.TropaNodeCounters()), &counters)
		if counters["dead"].Fails >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if c := counters["dead"]; c.Conns != 2 || c.Fails != 2 {
		t.Fatalf("dead: %+v", c)
	}
	if c := counters["node"]; c.Conns != 1 || c.Fails != 0 {
		t.Fatalf("node: %+v", c)
	}
}

func TestNodeCountersReadTheCoreStats(t *testing.T) {
	addr, stop := selfTestServer(t, false)
	defer stop()
	config := fmt.Sprintf(`{"log":{"loglevel":"warning"},"stats":{},"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"node","protocol":"freedom","settings":{"redirect":"%s"}}]}`, addr)
	parsed, err := coreserial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	x := &CoreController{coreInstance: inst}
	x.TropaNodeCounters()
	tropaSelfTest(inst, "node", "http://selftest.tropa.internal/", 5000, 131072)
	var counters map[string]tropaNodeCounter
	if err := json.Unmarshal([]byte(x.TropaNodeCounters()), &counters); err != nil {
		t.Fatal(err)
	}
	if counters["node"].Down < 131072 || counters["node"].Up <= 0 {
		t.Fatalf("%+v", counters)
	}
}

func TestGatewayHeaderTakesOnlyAPublicIPv4(t *testing.T) {
	cases := map[string]string{
		"89.19.220.1":   "89.19.220.1",
		" 89.19.220.1 ": "89.19.220.1",
		"10.0.0.1":      "",
		"192.168.1.1":   "",
		"127.0.0.1":     "",
		"169.254.1.1":   "",
		"224.0.0.1":     "",
		"0.0.0.0":       "",
		"2001:db8::1":   "",
		"router":        "",
		"":              "",
	}
	for in, want := range cases {
		if got := tropaGateway(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestTropaHeadersTakeOnlyPrintableTropaOnes(t *testing.T) {
	header := http.Header{}
	header.Set("Tropa-Exit", " Warsaw ")
	header.Set("Tropa-Bad", "line\nbreak")
	header.Set("Tropa-Long", strings.Repeat("x", tropaHeaderValueMax+1))
	header.Set("Server", "x2c")
	got := tropaHeaders(header)
	if len(got) != 1 || got["Tropa-Exit"] != "Warsaw" {
		t.Fatalf("%+v", got)
	}
	if tropaHeaders(http.Header{"Server": {"x2c"}}) != nil {
		t.Fatal("no Tropa headers must give nil (no JSON field)")
	}
}
