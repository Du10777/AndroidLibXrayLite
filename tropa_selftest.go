package libv2ray

// Tropa: checks against the self-test endpoint of an entry node. The node's Xray routes the name
// selftest.tropa.internal to a local service that answers with a fixed byte stream, so a check
// measures the first hop only and a captive portal or a stub page cannot pass for the node.
// The name is never resolved here: the request goes through a forced outbound, which hands the
// domain to the node inside the tunnel.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/wireguard"
)

const (
	tropaPatternSeed = "tropa-selftest-v1"
	// The stream is this block over and over: SHA-256 of the seed and a block counter, 32 bytes each.
	tropaPatternSize = 128 * 1024
)

var (
	tropaPatternOnce sync.Once
	tropaPatternData []byte
)

// tropaPattern is the self-test stream: byte i of any answer is tropaPattern()[i % tropaPatternSize].
func tropaPattern() []byte {
	tropaPatternOnce.Do(func() {
		data := make([]byte, 0, tropaPatternSize)
		seed := []byte(tropaPatternSeed)
		var counter [8]byte
		for i := uint64(0); len(data) < tropaPatternSize; i++ {
			binary.BigEndian.PutUint64(counter[:], i)
			sum := sha256.Sum256(append(append([]byte{}, seed...), counter[:]...))
			data = append(data, sum[:]...)
		}
		tropaPatternData = data
	})
	return tropaPatternData
}

// tropaVerifier checks a body against the pattern as it is read.
type tropaVerifier struct {
	offset   int64
	mismatch bool
}

func (v *tropaVerifier) Write(p []byte) (int, error) {
	pattern := tropaPattern()
	for done := 0; done < len(p) && !v.mismatch; {
		at := int(v.offset % tropaPatternSize)
		n := len(p) - done
		if n > tropaPatternSize-at {
			n = tropaPatternSize - at
		}
		if !bytes.Equal(p[done:done+n], pattern[at:at+n]) {
			v.mismatch = true
		}
		done += n
		v.offset += int64(n)
	}
	if v.mismatch {
		return 0, errTropaContent
	}
	return len(p), nil
}

var errTropaContent = errors.New("unexpected content (not the self-test stream)")

// tropaSelfTestResult is returned to Kotlin as JSON.
type tropaSelfTestResult struct {
	Status    int   `json:"status"`
	LatencyMs int64 `json:"latencyMs"` // until the response headers arrived
	TotalMs   int64 `json:"totalMs"`   // until the body was read (or the time ran out)
	Bytes     int64 `json:"bytes"`     // body bytes that matched the stream
	Verified  bool  `json:"verified"`  // every byte read matched (false also when nothing came)
	Complete  bool  `json:"complete"`  // maxBytes were read in time
	// The node's gateway from its answer (header Tropa-Gateway): the first public router on the node's
	// way out. The app pings it when the node stops answering from the phone's network.
	Gateway string `json:"gateway,omitempty"`
	// Every Tropa-* header of the answer (the exit's name and whatever the node says about itself
	// later), so the app reads new ones without a library change.
	Tropa map[string]string `json:"tropa,omitempty"`
	Error string            `json:"error,omitempty"`
}

// tropaGatewayHeader names the node's gateway in a self-test answer.
const tropaGatewayHeader = "Tropa-Gateway"

// Limits of what tropaHeaders passes on.
const (
	tropaHeaderPrefix   = "Tropa-"
	tropaHeadersMax     = 16
	tropaHeaderValueMax = 256
)

// tropaHeaders collects the Tropa-* headers of an answer: printable ASCII values only (a node sends
// anything else percent-encoded), each up to tropaHeaderValueMax bytes, at most tropaHeadersMax.
func tropaHeaders(header http.Header) map[string]string {
	var result map[string]string
	for name, values := range header {
		if !strings.HasPrefix(name, tropaHeaderPrefix) || len(values) == 0 || len(result) >= tropaHeadersMax {
			continue
		}
		value := strings.TrimSpace(values[0])
		if value == "" || len(value) > tropaHeaderValueMax || !tropaPrintable(value) {
			continue
		}
		if result == nil {
			result = make(map[string]string)
		}
		result[name] = value
	}
	return result
}

func tropaPrintable(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// tropaGateway keeps a header value only when it is a public IPv4 address.
func tropaGateway(value string) string {
	ip := net.ParseIP(strings.TrimSpace(value)).To4()
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || !ip.IsGlobalUnicast() {
		return ""
	}
	return ip.String()
}

// tropaClient sends requests through the running core; with a tag, through that outbound only.
// tropaWireGuardTarget gives a WireGuard outbound an address instead of a name. Xray's WireGuard
// outbound resolves a name target inside its own tunnel (gVisor netstack, DNS 1.1.1.1), past the
// core's DNS and its static hosts: the server's resolver does not know selftest.tropa.internal,
// the dial fails and the caller sees "io: read/write on closed pipe". Resolved here by the core's
// DNS (its hosts give the name an address), the request carries the name in its Host header, and
// the server's WireGuard inbound sniffs it and routes it to its self-test. Other outbounds (VLESS
// and the like) keep the name: the node resolves it. Without an address the target is unchanged.
func tropaWireGuardTarget(inst *core.Instance, tag string, dest corenet.Destination) corenet.Destination {
	if !dest.Address.Family().IsDomain() {
		return dest
	}
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return dest
	}
	getter, ok := manager.GetHandler(tag).(proxy.GetOutbound)
	if !ok {
		return dest
	}
	if _, wg := getter.GetOutbound().(*wireguard.Handler); !wg {
		return dest
	}
	client, ok := inst.GetFeature(dns.ClientType()).(dns.Client)
	if !ok || client == nil {
		return dest
	}
	ips, _, err := client.LookupIP(dest.Address.Domain(), dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil || len(ips) == 0 {
		return dest
	}
	dest.Address = corenet.IPAddress(ips[0])
	return dest
}

func tropaClient(inst *core.Instance, tag string, timeout time.Duration) (*http.Client, *http.Transport) {
	transport := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := corenet.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if err != nil {
				return nil, err
			}
			if tag != "" {
				ctx = session.SetForcedOutboundTagToContext(ctx, tag)
				dest = tropaWireGuardTarget(inst, tag, dest)
			}
			return core.Dial(ctx, inst, dest)
		},
	}
	return &http.Client{Transport: transport}, transport
}

// TropaSelfTest downloads up to maxBytes of the self-test stream from url through the outbound tag
// and checks every byte (JSON result). A node is alive when enough verified bytes came in time;
// that and the speed are decided by the caller. Bytes that came before the time ran out count.
func (x *CoreController) TropaSelfTest(outboundTag string, url string, timeoutMs int64, maxBytes int64) string {
	result := tropaSelfTest(x.instance(), outboundTag, url, timeoutMs, maxBytes)
	data, _ := json.Marshal(result)
	return string(data)
}

func tropaSelfTest(inst *core.Instance, tag string, url string, timeoutMs int64, maxBytes int64) tropaSelfTestResult {
	if inst == nil {
		return tropaSelfTestResult{Error: "core is not running"}
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if maxBytes <= 0 {
		maxBytes = tropaPatternSize
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	client, transport := tropaClient(inst, tag, timeout)
	defer transport.CloseIdleConnections()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return tropaSelfTestResult{Error: err.Error()}
	}
	request.Header.Set("Cache-Control", "no-cache")

	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return tropaSelfTestResult{Error: err.Error(), TotalMs: time.Since(start).Milliseconds()}
	}
	defer response.Body.Close()
	result := tropaSelfTestResult{Status: response.StatusCode, LatencyMs: time.Since(start).Milliseconds()}
	result.Gateway = tropaGateway(response.Header.Get(tropaGatewayHeader))
	result.Tropa = tropaHeaders(response.Header)
	if response.StatusCode != http.StatusOK {
		result.TotalMs = time.Since(start).Milliseconds()
		result.Error = fmt.Sprintf("HTTP %d", response.StatusCode)
		return result
	}
	verifier := &tropaVerifier{}
	read, err := io.Copy(verifier, io.LimitReader(response.Body, maxBytes))
	result.TotalMs = time.Since(start).Milliseconds()
	result.Bytes = verifier.offset
	if verifier.mismatch {
		// The bytes of the block that did not match are not counted.
		result.Bytes = read
	}
	result.Verified = !verifier.mismatch && result.Bytes > 0
	result.Complete = err == nil && !verifier.mismatch && read == maxBytes
	switch {
	case verifier.mismatch:
		result.Error = errTropaContent.Error()
	case err != nil:
		result.Error = err.Error()
	case read < maxBytes:
		result.Error = fmt.Sprintf("only %d bytes", read)
	}
	return result
}

// tropaSpeedResult is returned to Kotlin as JSON.
type tropaSpeedResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs"` // until the response headers (download) or the request started
	Bytes     int64  `json:"bytes"`     // moved within the measured time
	Ms        int64  `json:"ms"`        // the measured time
	Error     string `json:"error,omitempty"`
}

// TropaSpeedTest measures the speed of the first hop for about durationMs through the outbound tag
// (JSON result). Download: url is a long self-test stream, bytes are counted from the first one for
// durationMs. Upload: the stream is sent to url (POST, chunked) for durationMs and the node answers
// what it received and in how long ({"bytes":…,"ms":…}), so local buffers do not count as speed.
func (x *CoreController) TropaSpeedTest(outboundTag string, url string, durationMs int64, maxBytes int64, upload bool) string {
	var result tropaSpeedResult
	if upload {
		result = tropaUploadTest(x.instance(), outboundTag, url, durationMs, maxBytes)
	} else {
		result = tropaDownloadTest(x.instance(), outboundTag, url, durationMs, maxBytes)
	}
	data, _ := json.Marshal(result)
	return string(data)
}

// The measured time plus this much for the connection and the answer.
const tropaSpeedGrace = 5 * time.Second

func tropaDownloadTest(inst *core.Instance, tag string, url string, durationMs int64, maxBytes int64) tropaSpeedResult {
	if inst == nil {
		return tropaSpeedResult{Error: "core is not running"}
	}
	duration := time.Duration(durationMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), duration+tropaSpeedGrace)
	defer cancel()
	client, transport := tropaClient(inst, tag, tropaSpeedGrace)
	defer transport.CloseIdleConnections()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return tropaSpeedResult{Error: err.Error()}
	}
	request.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return tropaSpeedResult{Error: err.Error()}
	}
	defer response.Body.Close()
	result := tropaSpeedResult{LatencyMs: time.Since(start).Milliseconds()}
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("HTTP %d", response.StatusCode)
		return result
	}
	verifier := &tropaVerifier{}
	buffer := make([]byte, 32*1024)
	var first time.Time
	var deadline time.Time
	for maxBytes <= 0 || verifier.offset < maxBytes {
		n, readErr := response.Body.Read(buffer)
		if n > 0 {
			now := time.Now()
			if first.IsZero() {
				// The clock starts with the first bytes: the latency is not speed.
				first = now
				deadline = now.Add(duration)
			}
			if _, err := verifier.Write(buffer[:n]); err != nil {
				result.Error = err.Error()
				break
			}
			if !now.Before(deadline) {
				break
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				result.Error = readErr.Error()
			}
			break
		}
	}
	if !first.IsZero() {
		result.Ms = time.Since(first).Milliseconds()
	}
	result.Bytes = verifier.offset
	result.OK = result.Error == "" && result.Bytes > 0 && result.Ms > 0
	if result.Error != "" && result.Bytes >= tropaPatternSize && !verifier.mismatch {
		// The time ran out or the node closed early: what came is still a measurement.
		result.OK = result.Ms > 0
	}
	return result
}

// tropaPatternReader yields the self-test stream until the deadline, then ends the body.
type tropaPatternReader struct {
	offset   int64
	limit    int64
	duration time.Duration
	deadline time.Time
}

func (r *tropaPatternReader) Read(p []byte) (int, error) {
	now := time.Now()
	if r.deadline.IsZero() {
		r.deadline = now.Add(r.duration)
	} else if !now.Before(r.deadline) {
		return 0, io.EOF
	}
	if r.limit > 0 && r.offset >= r.limit {
		return 0, io.EOF
	}
	pattern := tropaPattern()
	n := 0
	for n < len(p) && (r.limit <= 0 || r.offset < r.limit) {
		at := int(r.offset % tropaPatternSize)
		c := copy(p[n:], pattern[at:])
		if r.limit > 0 && r.offset+int64(c) > r.limit {
			c = int(r.limit - r.offset)
		}
		n += c
		r.offset += int64(c)
	}
	return n, nil
}

func tropaUploadTest(inst *core.Instance, tag string, url string, durationMs int64, maxBytes int64) tropaSpeedResult {
	if inst == nil {
		return tropaSpeedResult{Error: "core is not running"}
	}
	duration := time.Duration(durationMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), duration+tropaSpeedGrace)
	defer cancel()
	client, transport := tropaClient(inst, tag, tropaSpeedGrace)
	defer transport.CloseIdleConnections()

	body := &tropaPatternReader{limit: maxBytes, duration: duration}
	// No length: the body goes out chunked until the reader stops.
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, io.NopCloser(body))
	if err != nil {
		return tropaSpeedResult{Error: err.Error()}
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	start := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return tropaSpeedResult{Error: err.Error(), Bytes: body.offset}
	}
	defer response.Body.Close()
	result := tropaSpeedResult{LatencyMs: time.Since(start).Milliseconds()}
	answer, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("HTTP %d", response.StatusCode)
		return result
	}
	var received struct {
		Bytes int64 `json:"bytes"`
		Ms    int64 `json:"ms"`
	}
	if err := json.Unmarshal(answer, &received); err != nil {
		result.Error = "bad answer: " + err.Error()
		return result
	}
	result.Bytes = received.Bytes
	result.Ms = received.Ms
	result.OK = received.Bytes > 0 && received.Ms > 0
	if !result.OK {
		result.Error = "nothing received"
	}
	return result
}
