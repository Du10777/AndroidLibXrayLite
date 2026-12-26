package libv2ray

// Tropa: the VK captcha of the white-list bypass. The core (vkturn, tropa_captcha.go) hands a
// captcha of the WorkSpace front to the solver installed here; the solver shows it in
// TropaTurnStatus ("captcha") and waits for TropaTurnSolveCaptcha. With test_captcha the
// wrapper poses a stand-in captcha at the first okcdn step: a local page on 127.0.0.1 that
// answers captchaNotRobot.check with a success_token as VK's does (redirect), or a picture
// with digits (image).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
)

var (
	// ErrTropaTurnCaptchaRefused: the person refused the captcha (TropaTurnRefuseCaptcha).
	ErrTropaTurnCaptchaRefused = errors.New("the captcha was refused")
	errTropaTurnNoSession      = errors.New("tropa-turn is not running")
	errTropaTurnNoCaptcha      = errors.New("no captcha is waiting for an answer")
	// errTropaTurnOtherCaptcha: the answer names a captcha that is gone (timed out or
	// answered); another one waits now and keeps its tries.
	errTropaTurnOtherCaptcha = errors.New("the answer is for another captcha")

	// tropaTurnCaptchaSeq numbers the captchas of the process: "captcha.id" of the status.
	tropaTurnCaptchaSeq atomic.Int64

	// tropaTurnLive is the running session for the core's solver: read without tropaTurnMu,
	// which a Stop holds while it waits for the session to end.
	tropaTurnLive atomic.Pointer[tropaTurnSession]
	// tropaTurnStartFail is the failure of the last TropaTurnStart that left nothing running.
	tropaTurnStartFail atomic.Pointer[tropaTurnFailure]
	// tropaTurnBootTick is how often the bootstrap wait looks whether a captcha is pending.
	tropaTurnBootTick = 200 * time.Millisecond
)

type tropaTurnFailure struct{ text, kind string }

type tropaTurnAnswer struct {
	text    string
	refused bool
}

// tropaTurnCaptchaView is "captcha" of TropaTurnStatus.
type tropaTurnCaptchaView struct {
	ID    int64  `json:"id"`              // pass it to TropaTurnSolveCaptcha / TropaTurnRefuseCaptcha
	Kind  string `json:"kind"`            // redirect (a page to open) or image (a picture and a text field)
	URL   string `json:"url,omitempty"`   // redirect: the page; the answer is success_token of its captchaNotRobot.check
	Image string `json:"image,omitempty"` // image: the picture's URL; the answer is its text
	Step  string `json:"step"`            // the core's step that met it
}

func tropaTurnCaptchaViewOf(c proxy.WorkspaceCaptcha, id int64) *tropaTurnCaptchaView {
	v := &tropaTurnCaptchaView{ID: id, Kind: c.Kind(), Step: c.Step}
	switch v.Kind {
	case "redirect":
		v.URL = c.RedirectURI
	case "image":
		v.Image = c.Img
	}
	return v
}

// TropaTurnSolveCaptcha answers the captcha id ("captcha.id" of TropaTurnStatus):
// success_token of captchaNotRobot.check for kind redirect, the picture's text for kind image.
// An answer to a captcha that is gone is refused and does not reach the one waiting now.
func TropaTurnSolveCaptcha(id int64, answer string) error {
	answer = strings.TrimSpace(answer)
	if answer == "" {
		return errors.New("the answer is empty")
	}
	return tropaTurnAnswerCaptcha(id, tropaTurnAnswer{text: answer})
}

// TropaTurnRefuseCaptcha gives the captcha id up: the step fails as a captcha
// (last_error_kind captcha) and the core tries again later with a new guest.
func TropaTurnRefuseCaptcha(id int64) error {
	return tropaTurnAnswerCaptcha(id, tropaTurnAnswer{refused: true})
}

func tropaTurnAnswerCaptcha(id int64, a tropaTurnAnswer) error {
	s := tropaTurnLive.Load()
	if s == nil {
		return errTropaTurnNoSession
	}
	s.mu.Lock()
	ch := s.captchaAns
	if ch != nil && s.captchaID != id {
		s.mu.Unlock()
		return errTropaTurnOtherCaptcha
	}
	if ch != nil {
		// Answered: the status stops showing it at once, not when the solver wakes.
		s.captcha, s.captchaAns = nil, nil
	}
	s.mu.Unlock()
	if ch == nil {
		return errTropaTurnNoCaptcha
	}
	ch <- a // buffered, one answer per captcha
	return nil
}

// tropaTurnSolver is the core's solver: it hands the captcha to the running session.
func tropaTurnSolver(ctx context.Context, c proxy.WorkspaceCaptcha) (proxy.WorkspaceCaptchaAnswer, error) {
	s := tropaTurnLive.Load()
	if s == nil {
		return proxy.WorkspaceCaptchaAnswer{}, errTropaTurnNoSession
	}
	return s.solveCaptcha(ctx, c)
}

func (s *tropaTurnSession) solveCaptcha(ctx context.Context, c proxy.WorkspaceCaptcha) (proxy.WorkspaceCaptchaAnswer, error) {
	var none proxy.WorkspaceCaptchaAnswer
	select {
	case s.captchaSem <- struct{}{}:
	case <-ctx.Done():
		return none, ctx.Err()
	case <-s.stop:
		return none, context.Canceled
	}
	defer func() { <-s.captchaSem }()

	ch := make(chan tropaTurnAnswer, 1)
	s.mu.Lock()
	s.captcha, s.captchaAns, s.captchaID = &c, ch, tropaTurnCaptchaSeq.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.captcha, s.captchaAns = nil, nil
		s.mu.Unlock()
	}()
	tropaTurnLogf("captcha (%s) at %s: waiting for the answer", c.Kind(), c.Step)

	select {
	case a := <-ch:
		if a.refused {
			tropaTurnLogf("captcha: refused")
			return none, ErrTropaTurnCaptchaRefused
		}
		tropaTurnLogf("captcha: answered (%d chars)", len(a.text))
		if c.Kind() == "image" {
			return proxy.WorkspaceCaptchaAnswer{Key: a.text}, nil
		}
		return proxy.WorkspaceCaptchaAnswer{SuccessToken: a.text}, nil
	case <-ctx.Done():
		return none, ctx.Err()
	case <-s.stop:
		return none, context.Canceled
	}
}

func (s *tropaTurnSession) captchaPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.captcha != nil
}

// installCaptcha makes s the solver's session, with its timeout and stand-in captcha.
func (s *tropaTurnSession) installCaptcha() error {
	var hook proxy.WorkspaceCaptchaTestHook
	if s.params.TestCaptcha != "" {
		t, err := newTropaTurnTestCaptcha(s.params.TestCaptcha)
		if err != nil {
			return err
		}
		s.test = t
		hook = t
		tropaTurnLogf("test captcha (%s) on %s", t.kind, t.base)
	}
	tropaTurnLive.Store(s)
	proxy.SetWorkspaceCaptchaSolver(tropaTurnSolver, time.Duration(s.params.CaptchaTimeoutSec)*time.Second)
	proxy.SetWorkspaceCaptchaTestHook(hook)
	return nil
}

func (s *tropaTurnSession) uninstallCaptcha() {
	if tropaTurnLive.CompareAndSwap(s, nil) {
		proxy.SetWorkspaceCaptchaTestHook(nil)
	}
	if s.test != nil {
		s.test.close()
	}
}

// ---- bootstrap wait and error kinds ------------------------------------------------------------

type tropaTurnBooter interface {
	WaitBootstrap(timeout time.Duration) error
}

// tropaTurnBootTimeout: no live connection within bootstrap_timeout_ms; stuck is what the
// last WorkSpace mint failed with, if anything; peerSilent — VK allocated relays, but our
// server answered no handshake through them (proxy.PeerUnanswered).
type tropaTurnBootTimeout struct {
	after      time.Duration
	stuck      error
	peerSilent bool
}

func (e *tropaTurnBootTimeout) Error() string {
	if e.stuck != nil {
		return fmt.Sprintf("bootstrap timeout after %s (the last guest join: %s)", e.after, proxy.WorkspaceFailureForLog(e.stuck))
	}
	if e.peerSilent {
		return fmt.Sprintf("bootstrap timeout after %s (the relay is up, the server did not answer the handshake)", e.after)
	}
	return fmt.Sprintf("bootstrap timeout after %s", e.after)
}
func (e *tropaTurnBootTimeout) Unwrap() error { return e.stuck }

// waitBootstrap waits for the first live connection; the time a captcha waits for its answer
// is not counted.
func (s *tropaTurnSession) waitBootstrap(px tropaTurnBooter) error {
	res := make(chan error, 1)
	go func() { res <- px.WaitBootstrap(24 * time.Hour) }()
	full := time.Duration(s.params.BootstrapTimeoutMs) * time.Millisecond
	budget := full
	tick := time.NewTicker(tropaTurnBootTick)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case err := <-res:
			return err
		case <-s.stop:
			return context.Canceled
		case now := <-tick.C:
			if !s.captchaPending() {
				budget -= now.Sub(last)
			}
			last = now
			if budget <= 0 {
				return &tropaTurnBootTimeout{after: full, stuck: proxy.LastWorkspaceMintError(), peerSilent: proxy.PeerUnanswered()}
			}
		}
	}
}

// tropaTurnErrKind: captcha, network, quota, server, link, port — by the error's type where it
// has one, else by the phase it happened in.
func tropaTurnErrKind(err error, where string) string {
	var bt *tropaTurnBootTimeout
	if errors.As(err, &bt) && bt.stuck == nil {
		if bt.peerSilent {
			return "server"
		}
		return "network"
	}
	if k := proxy.ErrorKind(err); k != "" {
		return k
	}
	switch where {
	case "link":
		return "link"
	case "bootstrap":
		return "network"
	}
	return "server"
}

// ---- the stand-in captcha --------------------------------------------------------------------

type tropaTurnTestCaptcha struct {
	kind  string // redirect or image
	token string // the success_token the page gives (redirect)
	text  string // the picture's digits (image)
	ln    net.Listener
	srv   *http.Server
	base  string // http://127.0.0.1:<port>
	posed atomic.Bool
	once  sync.Once
}

func tropaTurnRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newTropaTurnTestCaptcha(kind string) (*tropaTurnTestCaptcha, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	digits := ""
	for i := 0; i < 5; i++ {
		d, _ := rand.Int(rand.Reader, big.NewInt(10))
		digits += d.String()
	}
	t := &tropaTurnTestCaptcha{kind: kind, token: "tropa-test-" + tropaTurnRandHex(16), text: digits, ln: ln, base: "http://" + ln.Addr().String()}
	mux := http.NewServeMux()
	mux.HandleFunc("/not_robot_captcha", t.page)
	mux.HandleFunc("/method/captchaNotRobot.check", t.check)
	mux.HandleFunc("/captcha.png", t.picture)
	t.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = t.srv.Serve(ln) }()
	return t, nil
}

func (t *tropaTurnTestCaptcha) close() {
	t.once.Do(func() { _ = t.srv.Close() })
}

// Ask poses the captcha once, at the first okcdn step.
func (t *tropaTurnTestCaptcha) Ask(step string) *proxy.WorkspaceCaptcha {
	if !t.posed.CompareAndSwap(false, true) {
		return nil
	}
	c := &proxy.WorkspaceCaptcha{Step: step, SID: "tropa-test"}
	if t.kind == "image" {
		c.Img = t.base + "/captcha.png?sid=tropa-test"
	} else {
		c.SessionToken = "tropa-test-session"
		c.RedirectURI = t.base + "/not_robot_captcha?domain=vk.com&session_token=" + c.SessionToken
	}
	return c
}

func (t *tropaTurnTestCaptcha) Check(c proxy.WorkspaceCaptcha, a proxy.WorkspaceCaptchaAnswer) bool {
	if t.kind == "image" {
		return strings.TrimSpace(a.Key) == t.text
	}
	return a.SuccessToken == t.token
}

const tropaTurnTestPage = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tropa: test captcha</title></head>
<body style="font-family:sans-serif;margin:2em">
<p>Test captcha of Tropa (a stand-in for VK's "I'm not a robot").</p>
<button id="b" style="font-size:1.2em;padding:.6em 1.2em">I'm not a robot</button>
<p id="r"></p>
<script>
document.getElementById('b').onclick = function () {
  var body = 'session_token=' + encodeURIComponent(new URLSearchParams(location.search).get('session_token') || '') + '&domain=vk.com&answer=e30%3D';
  fetch('/method/captchaNotRobot.check?v=5.131', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: body})
    .then(function (r) { return r.json(); })
    .then(function (j) { document.getElementById('r').textContent = j.response && j.response.status === 'OK' ? 'OK' : 'ERROR'; });
};
</script></body></html>`

func (t *tropaTurnTestCaptcha) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(tropaTurnTestPage))
}

// check answers as VK's captchaNotRobot.check does when the captcha is passed.
func (t *tropaTurnTestCaptcha) check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"response": map[string]interface{}{"status": "OK", "success_token": t.token, "show_captcha_type": "checkbox"},
	})
}

// tropaTurnDigits is a 3x5 font of the digits, a row a string.
var tropaTurnDigits = [10][5]string{
	{"###", "#.#", "#.#", "#.#", "###"}, {"..#", "..#", "..#", "..#", "..#"},
	{"###", "..#", "###", "#..", "###"}, {"###", "..#", "###", "..#", "###"},
	{"#.#", "#.#", "###", "..#", "..#"}, {"###", "#..", "###", "..#", "###"},
	{"###", "#..", "###", "#.#", "###"}, {"###", "..#", "..#", "..#", "..#"},
	{"###", "#.#", "###", "#.#", "###"}, {"###", "#.#", "###", "..#", "###"},
}

// picture is a PNG with the digits drawn large on a noisy background.
func (t *tropaTurnTestCaptcha) picture(w http.ResponseWriter, r *http.Request) {
	const cell, pad = 8, 12
	wd := pad*2 + len(t.text)*4*cell
	ht := pad*2 + 5*cell
	img := image.NewRGBA(image.Rect(0, 0, wd, ht))
	noise := make([]byte, wd*ht)
	_, _ = rand.Read(noise)
	for y := 0; y < ht; y++ {
		for x := 0; x < wd; x++ {
			v := 225 + noise[y*wd+x]%30
			img.Set(x, y, color.RGBA{v, v, v, 255})
		}
	}
	ink := color.RGBA{40, 40, 120, 255}
	for i, ch := range t.text {
		glyph := tropaTurnDigits[ch-'0']
		for gy, row := range glyph {
			for gx, px := range row {
				if px != '#' {
					continue
				}
				x0, y0 := pad+i*4*cell+gx*cell, pad+gy*cell
				for y := y0; y < y0+cell; y++ {
					for x := x0; x < x0+cell; x++ {
						img.Set(x, y, ink)
					}
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(buf.Bytes())
}
