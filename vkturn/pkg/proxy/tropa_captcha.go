package proxy

// TROPA: the whole file is ours (Tropa fork), not anton48's.
//
// A captcha asked on the WorkSpace front (okcdn error_code 14) is handed to a
// solver the embedding app installs — a person answers it on a screen — and
// the step is sent again with the answer. With no solver the front behaves as
// the author's: the step fails with ErrWorkspaceCaptcha.
//
// 🚧 The format of an okcdn captcha is not known yet (none was met, report-5):
// the fields are looked for at the answer's top level and one level down, and
// the answer is sent back as VK's API takes it (success_token for the "I'm not
// a robot" page, captcha_sid + captcha_key for a picture). The whole captcha
// answer's shape goes to the log, values masked, so the first live one shows the truth.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	neturl "net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WorkspaceCaptcha is what a captcha answer of the WorkSpace front carried.
type WorkspaceCaptcha struct {
	Step         string  // the step that met it, e.g. "step4 (auth.anonymLogin)"
	RedirectURI  string  // the "I'm not a robot" page (kind "redirect")
	SessionToken string  // the captcha session's token, when the answer has one
	SID          string  // captcha_sid
	Img          string  // captcha_img: a picture with text (kind "image")
	Ts           float64 // captcha_ts
	Attempt      float64 // captcha_attempt
}

// Kind is "redirect" (a page), "image" (a picture with text) or "" (neither field).
func (c WorkspaceCaptcha) Kind() string {
	switch {
	case c.RedirectURI != "":
		return "redirect"
	case c.Img != "":
		return "image"
	}
	return ""
}

// WorkspaceCaptchaAnswer is a solver's answer: SuccessToken for a page
// (captchaNotRobot.check's success_token), Key for a picture (its text).
type WorkspaceCaptchaAnswer struct {
	SuccessToken string
	Key          string
}

// WorkspaceCaptchaSolver answers a captcha. ctx ends at the front's timeout;
// an error leaves the step failed (ErrWorkspaceCaptcha, the error unwrapped).
type WorkspaceCaptchaSolver func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error)

// WorkspaceCaptchaTestHook is the app's stand-in captcha for a debug build:
// Ask is called before each okcdn step and returns a captcha to pose instead
// of sending the step (nil: send it as usual); Check says whether the
// solver's answer to that captcha is right — then the step is sent as it was,
// with nothing of the answer in it.
type WorkspaceCaptchaTestHook interface {
	Ask(step string) *WorkspaceCaptcha
	Check(c WorkspaceCaptcha, a WorkspaceCaptchaAnswer) bool
}

const (
	tropaCaptchaDefaultTimeout = 5 * time.Minute
	// tropaCaptchaMaxAnswers: answers sent for one step; a captcha after the
	// last one fails the step.
	tropaCaptchaMaxAnswers = 2
)

var (
	tropaCaptchaMu      sync.RWMutex
	tropaCaptchaSolver  WorkspaceCaptchaSolver
	tropaCaptchaTimeout = tropaCaptchaDefaultTimeout
	tropaCaptchaTest    WorkspaceCaptchaTestHook

	// ErrCaptchaWrongAnswer: the test captcha's answer was not right.
	ErrCaptchaWrongAnswer = errors.New("the captcha answer is not right")
	// ErrCaptchaEmptyAnswer: the solver gave neither a token nor a text.
	ErrCaptchaEmptyAnswer = errors.New("the captcha answer is empty")
	// ErrCaptchaAgain: VK asked a captcha again after the last answer allowed.
	ErrCaptchaAgain = errors.New("a captcha is asked again after the answers")
)

// SetWorkspaceCaptchaSolver installs (nil removes) the solver and its timeout
// (<= 0: 5 minutes).
func SetWorkspaceCaptchaSolver(s WorkspaceCaptchaSolver, timeout time.Duration) {
	if timeout <= 0 {
		timeout = tropaCaptchaDefaultTimeout
	}
	tropaCaptchaMu.Lock()
	tropaCaptchaSolver, tropaCaptchaTimeout = s, timeout
	tropaCaptchaMu.Unlock()
}

// SetWorkspaceCaptchaTestHook installs (nil removes) the stand-in captcha.
func SetWorkspaceCaptchaTestHook(h WorkspaceCaptchaTestHook) {
	tropaCaptchaMu.Lock()
	tropaCaptchaTest = h
	tropaCaptchaMu.Unlock()
}

func tropaCaptchaConfig() (WorkspaceCaptchaSolver, time.Duration, WorkspaceCaptchaTestHook) {
	tropaCaptchaMu.RLock()
	defer tropaCaptchaMu.RUnlock()
	return tropaCaptchaSolver, tropaCaptchaTimeout, tropaCaptchaTest
}

// AsWorkspaceCaptcha returns the captcha an error of the front carries.
func AsWorkspaceCaptcha(err error) (WorkspaceCaptcha, bool) {
	var ce *workspaceCaptchaError
	if errors.As(err, &ce) {
		return ce.info, true
	}
	return WorkspaceCaptcha{}, false
}

// workspaceCaptchaOf reads a captcha answer's fields: the top level first,
// then the objects one level down (error, error_data, captcha, …).
func workspaceCaptchaOf(resp map[string]interface{}, step string) WorkspaceCaptcha {
	c := WorkspaceCaptcha{Step: step}
	read := func(m map[string]interface{}) {
		str := func(k string) string {
			switch v := m[k].(type) {
			case string:
				return v
			case float64:
				return fmt.Sprintf("%.0f", v)
			}
			return ""
		}
		num := func(k string) float64 { f, _ := m[k].(float64); return f }
		if c.RedirectURI == "" {
			c.RedirectURI = str("redirect_uri")
		}
		if c.SessionToken == "" {
			c.SessionToken = str("session_token")
		}
		if c.SID == "" {
			c.SID = str("captcha_sid")
		}
		if c.Img == "" {
			c.Img = str("captcha_img")
		}
		if c.Ts == 0 {
			c.Ts = num("captcha_ts")
		}
		if c.Attempt == 0 {
			c.Attempt = num("captcha_attempt")
		}
	}
	read(resp)
	for _, v := range resp {
		if m, ok := v.(map[string]interface{}); ok {
			read(m)
		}
	}
	if c.SessionToken == "" && c.RedirectURI != "" {
		if u, err := neturl.Parse(c.RedirectURI); err == nil {
			c.SessionToken = u.Query().Get("session_token")
		}
	}
	return c
}

// tropaPlainKeys: fields whose text is the service's word about the captcha, not a value of
// the request — kept in the log as they are (cut to 60 characters).
var tropaPlainKeys = map[string]bool{"error_msg": true, "show_captcha_type": true, "captcha_type": true, "type": true, "status": true}

// tropaMaskForLog copies an answer for the log with its shape and nothing of its values: a
// number or a bool stays, a URL keeps its scheme, host, path and query parameter NAMES, the
// service's words (tropaPlainKeys) stay, any other text becomes its length. The front's rule
// (creds_workspace.go: WorkspaceFailureDetail) is that no value of an answer reaches the log
// — a captcha's sid and its page's query are the request's values too.
func tropaMaskForLog(v interface{}, key string) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, vv := range x {
			out[k] = tropaMaskForLog(vv, k)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, vv := range x {
			out[i] = tropaMaskForLog(vv, key)
		}
		return out
	case string:
		if tropaPlainKeys[key] {
			return truncate(x, 60)
		}
		if u, err := neturl.Parse(x); err == nil && u.Scheme != "" && u.Host != "" {
			out := u.Scheme + "://" + u.Host + u.Path
			if u.RawQuery != "" {
				// name=value keeps its name; a part with no "=" is a value itself.
				var parts []string
				for _, part := range strings.Split(u.RawQuery, "&") {
					if k, v, ok := strings.Cut(part, "="); ok {
						parts = append(parts, fmt.Sprintf("%s=<%d chars>", k, len(v)))
					} else {
						parts = append(parts, fmt.Sprintf("<%d chars>", len(part)))
					}
				}
				sort.Strings(parts)
				out += "?" + strings.Join(parts, "&")
			}
			return out
		}
		return fmt.Sprintf("<%d chars>", len(x))
	}
	return v
}

// tropaLogCaptchaAnswer writes the whole captcha answer's shape (tropaMaskForLog).
func tropaLogCaptchaAnswer(step string, resp map[string]interface{}) {
	b, err := json.Marshal(tropaMaskForLog(resp, ""))
	if err != nil {
		return
	}
	log.Printf("workspace: %s — the captcha answer (values masked): %s", step, b)
}

// tropaWithCaptchaAnswer is the step's form with the answer in it.
func tropaWithCaptchaAnswer(form neturl.Values, c WorkspaceCaptcha, a WorkspaceCaptchaAnswer) neturl.Values {
	f := neturl.Values{}
	for k, v := range form {
		f[k] = append([]string(nil), v...)
	}
	for _, k := range []string{"success_token", "captcha_sid", "captcha_key"} {
		f.Del(k)
	}
	if a.SuccessToken != "" {
		f.Set("success_token", a.SuccessToken)
	}
	if c.SID != "" {
		f.Set("captcha_sid", c.SID)
	}
	if a.Key != "" {
		f.Set("captcha_key", a.Key)
	}
	return f
}

// tropaSolve hands c to the solver under the timeout.
func tropaSolve(solver WorkspaceCaptchaSolver, timeout time.Duration, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	log.Printf("workspace: %s — a captcha (%s) is handed to the solver, waiting up to %s", c.Step, c.Kind(), timeout)
	type res struct {
		a   WorkspaceCaptchaAnswer
		err error
	}
	ch := make(chan res, 1)
	go func() {
		a, err := solver(ctx, c)
		ch <- res{a, err}
	}()
	select {
	case r := <-ch:
		if r.err == nil && r.a.SuccessToken == "" && r.a.Key == "" {
			r.err = ErrCaptchaEmptyAnswer
		}
		return r.a, r.err
	case <-ctx.Done():
		return WorkspaceCaptchaAnswer{}, ctx.Err()
	}
}

// workspaceOKSolving sends an okcdn step through post and checks its answer;
// a captcha goes to the solver and the step is sent again with the answer.
// postErr is a failure to get an answer (the caller says it by its step);
// answerErr is the answer's own refusal (as okcdnAnswerError makes it).
func workspaceOKSolving(step string, form neturl.Values, post func(body []byte) (map[string]interface{}, error)) (resp map[string]interface{}, postErr, answerErr error) {
	solver, timeout, test := tropaCaptchaConfig()
	for answers := 0; ; answers++ {
		var c *WorkspaceCaptcha
		posed := false
		if test != nil && solver != nil {
			if c = test.Ask(step); c != nil {
				c.Step = step
				posed = true
				log.Printf("workspace: %s — the TEST captcha (%s) is posed instead of the step", step, c.Kind())
			}
		}
		if c == nil {
			resp, postErr = post([]byte(form.Encode()))
			if postErr != nil {
				return nil, postErr, nil
			}
			answerErr = okcdnAnswerError(resp, step)
			var ce *workspaceCaptchaError
			if answerErr == nil || !errors.As(answerErr, &ce) || solver == nil {
				return resp, nil, answerErr
			}
			if answers >= tropaCaptchaMaxAnswers {
				ce.cause = ErrCaptchaAgain
				return resp, nil, ce
			}
			info := ce.info
			c = &info
		}
		a, err := tropaSolve(solver, timeout, *c)
		if err == nil && posed && !test.Check(*c, a) {
			err = ErrCaptchaWrongAnswer
		}
		if err != nil {
			log.Printf("workspace: %s — the captcha was not answered: %s", step, tropaCaptchaCauseWords(err))
			return resp, nil, &workspaceCaptchaError{step: step, info: *c, cause: err}
		}
		log.Printf("workspace: %s — the captcha is answered (%s), sending the step again", step, map[bool]string{true: "token", false: "text"}[a.SuccessToken != ""])
		if !posed {
			form = tropaWithCaptchaAnswer(form, *c, a)
		}
	}
}

// tropaCaptchaCauseWords: why a captcha was not answered, in our words.
func tropaCaptchaCauseWords(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, ErrCaptchaWrongAnswer):
		return "the answer is not right"
	case errors.Is(err, ErrCaptchaEmptyAnswer):
		return "the answer is empty"
	case errors.Is(err, ErrCaptchaAgain):
		return "asked again after the answers"
	}
	return "the solver refused"
}

// ---- the last mint failure and the kind of an error ----------------------------------------

var tropaLastMintErr atomic.Pointer[error]

// tropaNoteMint keeps the last WorkSpace mint's failure (nil clears it).
func tropaNoteMint(err error) {
	if err == nil {
		tropaLastMintErr.Store(nil)
		return
	}
	tropaLastMintErr.Store(&err)
}

// ResetWorkspaceMintError forgets the last mint's failure: a new session of the
// wrapper must not take the failure of an earlier one for its own. It forgets
// the peer's handshakes too (PeerUnanswered), for the same reason.
func ResetWorkspaceMintError() {
	tropaNoteMint(nil)
	tropaPeerFails.Store(0)
	tropaPeerAnswered.Store(false)
}

// ---- the peer behind an allocated relay ------------------------------------------------------

var (
	tropaPeerFails    atomic.Int64 // handshakes with the peer that failed behind an allocated relay
	tropaPeerAnswered atomic.Bool  // the peer has answered a handshake
)

// tropaNotePeerHandshake keeps how the handshake with the peer (our server) went:
// it is tried only behind a relay VK has allocated, so its failure is the
// server's silence, not VK's. A handshake cut by our own stop says nothing.
func tropaNotePeerHandshake(err error) {
	if err == nil {
		tropaPeerAnswered.Store(true)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	tropaPeerFails.Add(1)
}

// PeerUnanswered: since the last reset VK allocated relays and the handshakes
// with the peer through them failed, and none succeeded — a bootstrap that
// timed out so waited for our server, not for VK.
func PeerUnanswered() bool {
	return !tropaPeerAnswered.Load() && tropaPeerFails.Load() > 0
}

// LastWorkspaceMintError is the last WorkSpace mint's failure since its last
// success (nil if none) — what a bootstrap that timed out was stuck on.
func LastWorkspaceMintError() error {
	if p := tropaLastMintErr.Load(); p != nil {
		return *p
	}
	return nil
}

// ErrorKind says what an error of the core is about, by its type: "captcha",
// "network", "quota", "link", "server", or "" when it is none of these.
func ErrorKind(err error) string {
	if err == nil {
		return ""
	}
	var (
		legacyCaptcha *CaptchaRequiredError
		unavailable   *CallUnavailableError
		netErr        *WorkspaceNetworkError
		te            *transportError
		refusal       *workspaceRefusal
		notJSON       *workspaceNotJSON
		garbled       *workspaceUndecodable
		short         *workspaceShort
		turnList      *TURNServerListError
		ne            net.Error
		opErr         *net.OpError
		dnsErr        *net.DNSError
	)
	switch {
	case errors.Is(err, ErrWorkspaceCaptcha), errors.As(err, &legacyCaptcha):
		return "captcha"
	case errors.As(err, &unavailable):
		return "link"
	case isQuotaError(err):
		return "quota"
	case errors.As(err, &refusal):
		if strings.HasPrefix(refusal.step, "step5") {
			return "link" // the join of the link itself was refused
		}
		return "server"
	case errors.As(err, &notJSON), errors.As(err, &garbled), errors.As(err, &short), errors.As(err, &turnList):
		return "server"
	case errors.As(err, &netErr), errors.As(err, &te), errors.As(err, &opErr), errors.As(err, &dnsErr), errors.As(err, &ne),
		errors.Is(err, context.DeadlineExceeded):
		return "network"
	}
	return ""
}
