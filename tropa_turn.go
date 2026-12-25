package libv2ray

// Tropa: the white-list bypass. The VK TURN Proxy core (anton48, Go pkg/proxy) runs inside the
// Tropa core process and relays the WireGuard datagrams of an Xray WireGuard outbound through
// TURN relays of VK calls to our vk-turn-proxy server. Xray talks to it on a local UDP address.
//
// The app is excluded from its own VPN, so the proxy's sockets (TURN, VK API) go out over the
// physical network as they are: no protect() and no dial hook (pkg/proxy/dialhook.go: nil hook =
// plain dial).

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
	"golang.org/x/crypto/blake2s"
)

// TropaTurnParams is the JSON of TropaTurnStart.
type TropaTurnParams struct {
	Server             string              `json:"server"`               // our vk-turn-proxy server, host:port
	Mode               string              `json:"mode"`                 // "srtp" (default) or "dtls"
	Link               string              `json:"link"`                 // a ready call link; empty = a guest VK WorkSpace link, created and cached
	NewLink            bool                `json:"new_link"`             // create a fresh WorkSpace link even if one is cached
	Conns              int                 `json:"conns"`                // parallel connections, default 30
	Listen             string              `json:"listen"`               // local UDP address for the Xray WireGuard outbound, default 127.0.0.1:51820
	CacheDir           string              `json:"cache_dir"`            // creds-pool.json and workspace-link.json; required
	UDP                bool                `json:"udp"`                  // UDP to the relays (default TCP: some white lists drop UDP)
	Relays             []string            `json:"relays"`               // override of the TURN relays, host:port
	VKHostIPs          map[string][]string `json:"vk_host_ips"`          // pre-resolved VK hosts (name -> IPs), optional
	BootstrapTimeoutMs int                 `json:"bootstrap_timeout_ms"` // wait for the first live connection, default 120000; the time a captcha waits for its answer is not counted
	CaptchaTimeoutSec  int                 `json:"captcha_timeout_sec"`  // how long a VK captcha waits for TropaTurnSolveCaptcha, default 300
	TestCaptcha        string              `json:"test_captcha"`         // debug builds only: "redirect" or "image" poses a stand-in captcha at the first okcdn step
	ReorderMs          *int                `json:"reorder_ms"`           // downlink reorder buffer: how long a WireGuard packet waits for a missing one, ms; 0 = off; absent = tropaTurnDefaultReorderMs
	PeerPublicKey      string              `json:"peer_public_key"`      // base64 WireGuard public key of the server peer: the bridge takes a new Xray address only with a handshake initiation whose mac1 is made for this key; empty = any handshake initiation

	mac1Key []byte // HASH("mac1----" || peer key), from PeerPublicKey
}

// TropaTurnLogSink receives every log line of the proxy (optional; the lines are also kept for
// TropaTurnLogs). Called from many goroutines.
type TropaTurnLogSink interface {
	OnTurnLog(line string)
}

const (
	tropaTurnDefaultListen  = "127.0.0.1:51820"
	tropaTurnDefaultConns   = 30
	tropaTurnLinkFile       = "workspace-link.json"
	tropaTurnCredFile       = "creds-pool.json"
	tropaTurnLogKeep        = 1000
	tropaTurnStopTimeout    = 5 * time.Second
	tropaTurnDefaultBootMs  = 120000
	tropaTurnMaxDatagram    = 65535
	tropaTurnDefaultCaptcha = 300
	// tropaTurnDefaultReorderMs: the reorder buffer when reorder_ms is absent; task 11 A/B: one TCP
	// stream 20-62 KB/s off, 150-540 KB/s with 40-200 ms, best mean at 120.
	tropaTurnDefaultReorderMs = 120
)

func (p *TropaTurnParams) normalize() error {
	if p.Server == "" {
		return errors.New("server is empty")
	}
	if _, _, err := net.SplitHostPort(p.Server); err != nil {
		return fmt.Errorf("server %q: %w", p.Server, err)
	}
	switch p.Mode {
	case "":
		p.Mode = "srtp"
	case "srtp", "dtls":
	default:
		return fmt.Errorf("mode %q: want srtp or dtls", p.Mode)
	}
	if p.Conns <= 0 {
		p.Conns = tropaTurnDefaultConns
	}
	if p.Listen == "" {
		p.Listen = tropaTurnDefaultListen
	}
	host, _, err := net.SplitHostPort(p.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", p.Listen, err)
	}
	// The bridge carries the WireGuard of the whole bypass: never open it to the network.
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen %q: want a loopback IP address", p.Listen)
	}
	p.mac1Key = nil
	if p.PeerPublicKey != "" {
		k, err := base64.StdEncoding.DecodeString(p.PeerPublicKey)
		if err != nil || len(k) != 32 {
			return errors.New("peer_public_key: want a base64 WireGuard key (32 bytes)")
		}
		p.mac1Key = tropaTurnMac1Key(k)
	}
	if p.CacheDir == "" {
		return errors.New("cache_dir is empty")
	}
	if p.BootstrapTimeoutMs <= 0 {
		p.BootstrapTimeoutMs = tropaTurnDefaultBootMs
	}
	if p.CaptchaTimeoutSec <= 0 {
		p.CaptchaTimeoutSec = tropaTurnDefaultCaptcha
	}
	if p.ReorderMs == nil {
		v := tropaTurnDefaultReorderMs
		p.ReorderMs = &v
	}
	if *p.ReorderMs < 0 || *p.ReorderMs > tropaTurnReorderMaxMs {
		return fmt.Errorf("reorder_ms %d: want 0..%d", *p.ReorderMs, tropaTurnReorderMaxMs)
	}
	switch p.TestCaptcha {
	case "", "redirect", "image":
	default:
		return fmt.Errorf("test_captcha %q: want redirect or image", p.TestCaptcha)
	}
	for _, r := range p.Relays {
		if _, _, err := net.SplitHostPort(r); err != nil {
			return fmt.Errorf("relay %q: %w", r, err)
		}
	}
	return nil
}

func (p *TropaTurnParams) proxyConfig(link string) proxy.Config {
	return proxy.Config{
		PeerAddr:      p.Server,
		VKLink:        link,
		UseSrtp:       p.Mode == "srtp",
		UseDTLS:       p.Mode == "dtls",
		UseUDP:        p.UDP,
		NumConns:      p.Conns,
		TurnServers:   p.Relays,
		CredCachePath: filepath.Join(p.CacheDir, tropaTurnCredFile),
		// 0 would pin GOMAXPROCS of the whole process to 2 (the iOS budget, proxy.go
		// applyGOMAXPROCS) and slow Xray down; -1 leaves Go's default.
		GOMAXPROCS: -1,
	}
}

// ---- log ring -------------------------------------------------------------------------------

type tropaTurnLogRing struct {
	mu    sync.Mutex
	lines []string
	next  int64 // seq of the next line
	sink  TropaTurnLogSink
}

func (r *tropaTurnLogRing) add(line string) {
	r.mu.Lock()
	r.lines = append(r.lines, line)
	if len(r.lines) > tropaTurnLogKeep {
		r.lines = r.lines[len(r.lines)-tropaTurnLogKeep:]
	}
	r.next++
	sink := r.sink
	r.mu.Unlock()
	if sink != nil {
		sink.OnTurnLog(line)
	}
}

// since returns the lines with seq >= after and the seq to ask next time.
func (r *tropaTurnLogRing) since(after int64) ([]string, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := r.next - int64(len(r.lines))
	if after < first {
		after = first
	}
	if after > r.next {
		after = r.next
	}
	out := append([]string(nil), r.lines[after-first:]...)
	return out, r.next
}

// Write is the std log output: pkg/proxy logs with log.Printf.
func (r *tropaTurnLogRing) Write(b []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		r.add(l)
	}
	return len(b), nil
}

var (
	tropaTurnLog        = &tropaTurnLogRing{}
	tropaTurnLogInstall sync.Once
)

func tropaTurnLogf(format string, args ...any) {
	tropaTurnLog.add(time.Now().Format("2006/01/02 15:04:05 ") + "tropa-turn: " + fmt.Sprintf(format, args...))
}

// ---- UDP relay between Xray and the proxy -------------------------------------------------------

// tropaTurnPipe is the packet side of *proxy.Proxy (a fake in tests).
type tropaTurnPipe interface {
	SendPacket(data []byte) error
	ReceivePacketUntil(done <-chan struct{}, buf []byte) (int, error)
}

type tropaTurnRelay struct {
	pc      net.PacketConn
	peer    atomic.Pointer[net.Addr] // the Xray address: set and changed only by a WireGuard handshake initiation
	mac1Key []byte                   // nil: any handshake initiation is taken (no peer_public_key)
	pipe    atomic.Pointer[tropaTurnPipe]
	done    chan struct{}
	wg      sync.WaitGroup
	up      atomic.Int64 // datagrams Xray -> proxy
	down    atomic.Int64 // datagrams proxy -> Xray
	drop    atomic.Int64 // datagrams from Xray while no proxy was attached
	foreign atomic.Int64 // datagrams from another address that are not a handshake initiation: dropped
	ro      *tropaTurnReorder

	mu     sync.Mutex // closed vs attach: no wg.Add after close's Wait
	closed bool
}

func newTropaTurnRelay(listen string, reorderMs int, mac1Key []byte) (*tropaTurnRelay, error) {
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, err
	}
	r := &tropaTurnRelay{pc: pc, mac1Key: mac1Key, done: make(chan struct{})}
	r.ro = newTropaTurnReorder(reorderMs, r.toXray)
	r.wg.Add(1)
	go r.readLoop()
	return r, nil
}

// WireGuard handshake initiation: type 1, 148 bytes, mac1 over the first 116 (the WireGuard
// paper, 5.4.2 and 5.4.4).
const (
	tropaTurnWGInitLen  = 148
	tropaTurnWGMac1At   = 116
	tropaTurnWGMac1Size = 16
)

// tropaTurnMac1Key is HASH(LABEL_MAC1 || Spub_responder): the key of mac1 for the peer key.
func tropaTurnMac1Key(peerKey []byte) []byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("mac1----"))
	h.Write(peerKey)
	return h.Sum(nil)
}

// tropaTurnIsWGInit: b is a WireGuard handshake initiation; with mac1Key, one made for that
// peer key (only who knows the key can make it; a stray app on the phone does not).
func tropaTurnIsWGInit(b, mac1Key []byte) bool {
	if len(b) != tropaTurnWGInitLen || b[0] != 1 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return false
	}
	if mac1Key == nil {
		return true
	}
	m, err := blake2s.New128(mac1Key)
	if err != nil {
		return false
	}
	m.Write(b[:tropaTurnWGMac1At])
	return subtle.ConstantTimeCompare(m.Sum(nil), b[tropaTurnWGMac1At:tropaTurnWGMac1At+tropaTurnWGMac1Size]) == 1
}

// admit: a datagram from the pinned Xray address passes; from another address only a
// handshake initiation passes, and it moves the pin there (Xray restarted on a new port).
// Anything else — another app on the phone writing to the loopback port — is dropped, so it
// can neither take the downlink nor push its bytes to the server.
func (r *tropaTurnRelay) admit(addr net.Addr, b []byte) bool {
	if cur := r.peer.Load(); cur != nil && (*cur).String() == addr.String() {
		return true
	}
	if !tropaTurnIsWGInit(b, r.mac1Key) {
		return false
	}
	r.peer.Store(&addr)
	return true
}

func (r *tropaTurnRelay) readLoop() {
	defer r.wg.Done()
	buf := make([]byte, tropaTurnMaxDatagram)
	for {
		n, addr, err := r.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if !r.admit(addr, buf[:n]) {
			r.foreign.Add(1)
			continue
		}
		pp := r.pipe.Load()
		if pp == nil {
			r.drop.Add(1)
			continue
		}
		if (*pp).SendPacket(buf[:n]) == nil {
			r.up.Add(1)
		}
	}
}

// attach hands datagrams to pipe and starts its downlink pump; the pump ends when the pipe
// returns an error (proxy stopped) or the relay closes.
func (r *tropaTurnRelay) attach(pipe tropaTurnPipe) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.pipe.Store(&pipe)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, tropaTurnMaxDatagram)
		for {
			n, err := pipe.ReceivePacketUntil(r.done, buf)
			if err != nil {
				return
			}
			r.ro.push(buf[:n])
		}
	}()
}

// toXray sends one downlink datagram to the pinned Xray address.
func (r *tropaTurnRelay) toXray(b []byte) {
	if a := r.peer.Load(); a != nil {
		if _, err := r.pc.WriteTo(b, *a); err == nil {
			r.down.Add(1)
		}
	}
}

func (r *tropaTurnRelay) detach() { r.pipe.Store(nil) }

func (r *tropaTurnRelay) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.mu.Unlock()
	r.detach()
	close(r.done)
	r.pc.Close()
	r.wg.Wait()
	r.ro.close()
}

// ---- the session ---------------------------------------------------------------------------------

type tropaTurnSession struct {
	params TropaTurnParams
	relay  *tropaTurnRelay
	stop   chan struct{}
	ended  chan struct{}

	mu         sync.Mutex
	state      string // starting, link, bootstrap, up, error, stopped
	lastErr    string
	linkSource string // given, cache, new
	px         tropaTurnCore
	started    time.Time

	lastErrKind string                  // captcha, network, quota, server, link, port
	captcha     *proxy.WorkspaceCaptcha // the captcha waiting for its answer
	captchaID   int64                   // its id ("captcha.id"): an answer must name it
	captchaAns  chan tropaTurnAnswer    // where TropaTurnSolveCaptcha puts it
	captchaSem  chan struct{}           // one captcha at a time
	test        *tropaTurnTestCaptcha   // the stand-in captcha (test_captcha)
}

func (s *tropaTurnSession) set(state, errText string) {
	s.mu.Lock()
	s.state = state
	if errText != "" {
		s.lastErr = errText
	}
	s.mu.Unlock()
}

// fail sets the state with err as the last error and its kind; where is the phase
// ("link", "bootstrap") for an error whose type says nothing.
func (s *tropaTurnSession) fail(state string, err error, where string) {
	kind := tropaTurnErrKind(err, where)
	s.mu.Lock()
	s.state = state
	s.lastErr = err.Error()
	s.lastErrKind = kind
	s.mu.Unlock()
}

func (s *tropaTurnSession) stopped() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

// tropaTurnCore is what the wrapper uses of *proxy.Proxy (a fake in tests).
type tropaTurnCore interface {
	tropaTurnPipe
	tropaTurnBooter
	Start() error
	StopWithTimeout(timeout time.Duration)
	GetStats() proxy.Stats
	OnPathChange()
	OnPathUp()
}

var (
	// tropaTurnLifeMu orders Start and Stop: held while the old session shuts down (up to
	// ~10 s), so a new one binds the port only after the old one freed it.
	tropaTurnLifeMu sync.Mutex
	// tropaTurnMu guards only tropaTurnCur: Status and NetworkChanged take it for a moment
	// and never wait for a shutdown.
	tropaTurnMu  sync.Mutex
	tropaTurnCur *tropaTurnSession
	// tropaTurnRunner is the session body; tests replace it to stay off the network.
	tropaTurnRunner = (*tropaTurnSession).run
	// tropaTurnCreateLink makes a guest WorkSpace call; tests replace it.
	tropaTurnCreateLink = proxy.CreateWorkspaceCall
	// tropaTurnResetMint forgets the core's last guest failure; tests count the calls.
	tropaTurnResetMint = proxy.ResetWorkspaceMintError
	// tropaTurnNewCore makes the core's proxy; tests replace it.
	tropaTurnNewCore = func(cfg proxy.Config) tropaTurnCore { return proxy.NewProxy(cfg) }
)

// tropaTurnTake detaches the current session (Status says stopped from here on); the caller
// shuts it down without tropaTurnMu.
func tropaTurnTake() *tropaTurnSession {
	tropaTurnMu.Lock()
	defer tropaTurnMu.Unlock()
	s := tropaTurnCur
	tropaTurnCur = nil
	return s
}

// TropaTurnStart starts the bypass with paramsJSON (TropaTurnParams). It returns as soon as the
// local UDP address is bound; the link, the creds and the connections come up in the background —
// watch TropaTurnStatus. A running bypass is stopped first.
func TropaTurnStart(paramsJSON string) error {
	var p TropaTurnParams
	if err := json.Unmarshal([]byte(paramsJSON), &p); err != nil {
		return fmt.Errorf("tropa-turn params: %w", err)
	}
	if err := p.normalize(); err != nil {
		return fmt.Errorf("tropa-turn params: %w", err)
	}
	if err := os.MkdirAll(p.CacheDir, 0o700); err != nil {
		return fmt.Errorf("tropa-turn cache_dir: %w", err)
	}
	tropaTurnLogInstall.Do(func() {
		log.SetOutput(tropaTurnLog)
		log.SetFlags(log.LstdFlags)
	})

	tropaTurnLifeMu.Lock()
	defer tropaTurnLifeMu.Unlock()
	if old := tropaTurnTake(); old != nil {
		old.shutdown()
	}
	tropaTurnStartFail.Store(nil)
	// A guest failure of an earlier session (another network, maybe hours ago) says nothing
	// about this one: without the reset a bootstrap timeout here would take its kind.
	tropaTurnResetMint()
	relay, err := newTropaTurnRelay(p.Listen, *p.ReorderMs, p.mac1Key)
	if err != nil {
		err = fmt.Errorf("tropa-turn listen %s: %w", p.Listen, err)
		tropaTurnStartFail.Store(&tropaTurnFailure{text: err.Error(), kind: "port"})
		return err
	}
	s := &tropaTurnSession{
		params:     p,
		relay:      relay,
		stop:       make(chan struct{}),
		ended:      make(chan struct{}),
		state:      "starting",
		started:    time.Now(),
		captchaSem: make(chan struct{}, 1),
	}
	if err := s.installCaptcha(); err != nil {
		relay.close()
		return fmt.Errorf("tropa-turn test_captcha: %w", err)
	}
	tropaTurnMu.Lock()
	tropaTurnCur = s
	tropaTurnMu.Unlock()
	go func() {
		defer close(s.ended)
		tropaTurnRunner(s)
	}()
	return nil
}

// TropaTurnStop stops the bypass and frees the local UDP address.
func TropaTurnStop() {
	tropaTurnLifeMu.Lock()
	defer tropaTurnLifeMu.Unlock()
	if s := tropaTurnTake(); s != nil {
		s.shutdown()
	}
}

func (s *tropaTurnSession) shutdown() {
	close(s.stop)
	s.uninstallCaptcha()
	s.mu.Lock()
	px := s.px
	s.mu.Unlock()
	if px != nil {
		px.StopWithTimeout(tropaTurnStopTimeout)
	}
	s.relay.close()
	select {
	case <-s.ended:
	case <-time.After(tropaTurnStopTimeout):
		tropaTurnLogf("stop: the session goroutine did not end in %s", tropaTurnStopTimeout)
	}
	tropaTurnLogf("stopped")
}

// TropaTurnNetworkChanged tells the proxy the network came up anew (Wi-Fi <-> mobile): it
// restarts its sessions at once instead of waiting for dead allocations to time out.
func TropaTurnNetworkChanged() {
	tropaTurnMu.Lock()
	s := tropaTurnCur
	tropaTurnMu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	px := s.px
	s.mu.Unlock()
	if px != nil {
		// As the iOS bridge: every path event marks the pool (wgPathChanged), a satisfied
		// path rotates the group and restarts the sessions (wgPathUp).
		px.OnPathChange()
		px.OnPathUp()
	}
}

// TropaTurnSetLogSink sets (or with nil removes) the log callback.
func TropaTurnSetLogSink(sink TropaTurnLogSink) {
	tropaTurnLog.mu.Lock()
	tropaTurnLog.sink = sink
	tropaTurnLog.mu.Unlock()
}

// TropaTurnLogs returns {"next":N,"lines":[...]}: the kept lines from seq `after` on; pass next
// back as `after` to read only new lines.
func TropaTurnLogs(after int64) string {
	lines, next := tropaTurnLog.since(after)
	if lines == nil {
		lines = []string{}
	}
	b, _ := json.Marshal(struct {
		Next  int64    `json:"next"`
		Lines []string `json:"lines"`
	}{next, lines})
	return string(b)
}

type tropaTurnStatus struct {
	State          string                `json:"state"`
	Mode           string                `json:"mode,omitempty"`
	Listen         string                `json:"listen,omitempty"`
	LinkReady      bool                  `json:"link_ready"`
	LinkSource     string                `json:"link_source,omitempty"`
	ActiveConns    int32                 `json:"active_conns"`
	TotalConns     int32                 `json:"total_conns"`
	PoolFilled     int32                 `json:"pool_filled"`
	PoolSize       int32                 `json:"pool_size"`
	TxBytes        int64                 `json:"tx_bytes"`
	RxBytes        int64                 `json:"rx_bytes"`
	Reconnects     int64                 `json:"reconnects"`
	UptimeSec      int64                 `json:"uptime_sec"`
	LastError      string                `json:"last_error,omitempty"`
	LastErrorKind  string                `json:"last_error_kind,omitempty"` // captcha, network, quota, server, link, port
	CaptchaPending bool                  `json:"captcha_pending"`           // a captcha waits for TropaTurnSolveCaptcha
	Captcha        *tropaTurnCaptchaView `json:"captcha,omitempty"`
	QuotaRefusals  int64                 `json:"quota_refusals"`
	UDPUp          int64                 `json:"udp_up"`
	UDPDown        int64                 `json:"udp_down"`
	UDPDropped     int64                 `json:"udp_dropped"`
	UDPForeign     int64                 `json:"udp_foreign"` // datagrams from another address than Xray's that are not its handshake: dropped
	ReorderMs      int                   `json:"reorder_ms"`
	ReorderHeld    int64                 `json:"reorder_held"`     // downlink packets held for a missing one
	ReorderInOrder int64                 `json:"reorder_in_order"` // held ones released in order when the gap filled
	ReorderTimeout int64                 `json:"reorder_timeout"`  // held ones released by the timeout or the buffer limit
	ReorderLate    int64                 `json:"reorder_late"`     // late packets and repeats passed at once
	ReorderSkipped int64                 `json:"reorder_skipped"`  // counters given up
}

// TropaTurnStatus returns the state as JSON (tropaTurnStatus); {"state":"stopped"} when off.
func TropaTurnStatus() string {
	tropaTurnMu.Lock()
	s := tropaTurnCur
	tropaTurnMu.Unlock()
	st := tropaTurnStatus{State: "stopped"}
	if s == nil {
		if f := tropaTurnStartFail.Load(); f != nil {
			st.LastError, st.LastErrorKind = f.text, f.kind
		}
	}
	if s != nil {
		s.mu.Lock()
		st.State = s.state
		st.LastError = s.lastErr
		st.LastErrorKind = s.lastErrKind
		if c := s.captcha; c != nil {
			st.CaptchaPending = true
			st.Captcha = tropaTurnCaptchaViewOf(*c, s.captchaID)
		}
		st.LinkSource = s.linkSource
		st.LinkReady = s.linkSource != ""
		px := s.px
		s.mu.Unlock()
		st.Mode = s.params.Mode
		st.Listen = s.params.Listen
		st.UptimeSec = int64(time.Since(s.started).Seconds())
		st.UDPUp = s.relay.up.Load()
		st.UDPDown = s.relay.down.Load()
		st.UDPDropped = s.relay.drop.Load()
		st.UDPForeign = s.relay.foreign.Load()
		st.ReorderMs = *s.params.ReorderMs
		ro := &s.relay.ro.st
		st.ReorderHeld, st.ReorderInOrder, st.ReorderTimeout = ro.held.Load(), ro.inOrder.Load(), ro.timedOut.Load()
		st.ReorderLate, st.ReorderSkipped = ro.late.Load(), ro.skipped.Load()
		if px != nil {
			ps := px.GetStats()
			st.ActiveConns = ps.ActiveConns
			st.TotalConns = ps.TotalConns
			st.PoolFilled = ps.CredPoolFilled
			st.PoolSize = ps.CredPoolSize
			st.TxBytes = ps.TxBytes
			st.RxBytes = ps.RxBytes
			st.Reconnects = ps.Reconnects
			// The legacy path's captcha (not the WorkSpace guest's): no answer is taken for it here.
			st.CaptchaPending = st.CaptchaPending || ps.CaptchaImageURL != ""
			st.QuotaRefusals = ps.CredPoolQuotaRefusals
			if ps.AuthError != "" {
				st.LastError = ps.AuthError
				st.LastErrorKind = "server"
			}
		}
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// ---- link cache ----------------------------------------------------------------------------------

type tropaTurnLinkCache struct {
	Link    string `json:"link"`
	Created int64  `json:"created"` // unix seconds
}

func tropaTurnLoadLink(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, tropaTurnLinkFile))
	if err != nil {
		return ""
	}
	var c tropaTurnLinkCache
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.Link
}

func tropaTurnSaveLink(dir, link string) error {
	b, _ := json.Marshal(tropaTurnLinkCache{Link: link, Created: time.Now().Unix()})
	tmp := filepath.Join(dir, tropaTurnLinkFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, tropaTurnLinkFile))
}

// resolveLink returns the link to use and where it came from.
func (s *tropaTurnSession) resolveLink(forceNew bool) (string, string, error) {
	p := s.params
	if p.Link != "" {
		return p.Link, "given", nil
	}
	if !forceNew && !p.NewLink {
		if l := tropaTurnLoadLink(p.CacheDir); l != "" {
			return l, "cache", nil
		}
	}
	l, err := tropaTurnCreateLink()
	if err != nil {
		return "", "", fmt.Errorf("workspace link: %w", err)
	}
	if err := tropaTurnSaveLink(p.CacheDir, l); err != nil {
		tropaTurnLogf("link cache not saved: %v", err)
	}
	return l, "new", nil
}

// run: link -> proxy -> bootstrap -> up. A cached link that fails to bootstrap is replaced by a
// fresh one once (the call behind it may have ended).
func (s *tropaTurnSession) run() {
	proxy.SetVKCookieAuth(false, "", nil)
	if len(s.params.VKHostIPs) > 0 {
		proxy.SetVKHostIPs(s.params.VKHostIPs)
	}
	forceNew := false
	for attempt := 1; attempt <= 2; attempt++ {
		if s.stopped() {
			return
		}
		s.set("link", "")
		link, source, err := s.resolveLink(forceNew)
		if err != nil {
			tropaTurnLogf("%v", err)
			s.fail("error", err, "link")
			return
		}
		s.mu.Lock()
		s.linkSource = source
		s.mu.Unlock()
		tropaTurnLogf("link: %s; server %s, mode %s, %d conns, listen %s", source, s.params.Server, s.params.Mode, s.params.Conns, s.params.Listen)

		px := tropaTurnNewCore(s.params.proxyConfig(link))
		s.mu.Lock()
		if s.stopped() {
			s.mu.Unlock()
			return
		}
		s.px = px
		s.mu.Unlock()
		s.set("bootstrap", "")
		go func() {
			if err := px.Start(); err != nil {
				tropaTurnLogf("proxy start: %v", err)
			}
		}()
		err = s.waitBootstrap(px)
		if s.stopped() {
			return
		}
		if err == nil {
			s.relay.attach(px)
			s.set("up", "")
			tropaTurnLogf("up")
			return
		}
		tropaTurnLogf("bootstrap: %v", err)
		s.fail("error", err, "bootstrap")
		// Stop the core in any case: left running it would go on minting guests (spending
		// VK's quota, posing captchas) with no relay attached, until the next Start.
		px.StopWithTimeout(tropaTurnStopTimeout)
		s.mu.Lock()
		s.px = nil
		s.mu.Unlock()
		if source != "cache" {
			return
		}
		forceNew = true
	}
}
