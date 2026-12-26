package proxy

// TROPA: tests of tropa_captcha.go (ours).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wsCaptchaAnswer = `{"error_code":14,"error_msg":"Captcha needed","error_data":{"captcha_sid":"777","redirect_uri":"https://id.vk.ru/not_robot_captcha?domain=vk.com&session_token=SESSTOK-FIXTURE-zz","captcha_ts":1700000000.5,"captcha_attempt":1}}`

func useSolver(t *testing.T, s WorkspaceCaptchaSolver, timeout time.Duration) {
	t.Helper()
	SetWorkspaceCaptchaSolver(s, timeout)
	t.Cleanup(func() { SetWorkspaceCaptchaSolver(nil, 0); SetWorkspaceCaptchaTestHook(nil) })
}

func (f *fakeWorkspace) setAnswer(key, answer string) {
	f.mu.Lock()
	f.answers[key] = answer
	f.mu.Unlock()
}

func (f *fakeWorkspace) requestsOf(key string) []wsRequest {
	var out []wsRequest
	for _, r := range f.requests() {
		if r.key == key {
			out = append(out, r)
		}
	}
	return out
}

// A captcha at a step goes to the solver with its fields; the step is sent again with the
// answer and the mint goes on.
func TestTropaCaptchaIsSolvedAndTheStepSentAgain(t *testing.T) {
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	login := f.answers[wsKeyLogin]
	f.answers[wsKeyLogin] = wsCaptchaAnswer
	var got WorkspaceCaptcha
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		got = c
		f.setAnswer(wsKeyLogin, login)
		return WorkspaceCaptchaAnswer{SuccessToken: "SUCCESS-FIXTURE"}, nil
	}, time.Second)

	creds, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if err != nil {
		t.Fatalf("the mint failed: %v", err)
	}
	if creds.Username != wsTurnUser {
		t.Errorf("username %q", creds.Username)
	}
	if got.Step != "step4 (auth.anonymLogin)" || got.Kind() != "redirect" || got.SID != "777" ||
		got.SessionToken != "SESSTOK-FIXTURE-zz" || got.Ts != 1700000000.5 || got.Attempt != 1 {
		t.Errorf("the solver got %+v", got)
	}
	logins := f.requestsOf(wsKeyLogin)
	if len(logins) != 2 {
		t.Fatalf("%d logins, want 2", len(logins))
	}
	if logins[0].form.Get("success_token") != "" {
		t.Error("the first sending carries a success_token")
	}
	if logins[1].form.Get("success_token") != "SUCCESS-FIXTURE" || logins[1].form.Get("captcha_sid") != "777" ||
		logins[1].form.Get("session_data") != logins[0].form.Get("session_data") {
		t.Errorf("the second sending: %v", logins[1].form)
	}
	said := logged()
	const mark = "the captcha answer (values masked): "
	at := strings.Index(said, mark)
	if at < 0 {
		t.Fatalf("the whole captcha answer is not in the log:\n%s", said)
	}
	line := said[at+len(mark):]
	line = line[:strings.IndexByte(line, '\n')]
	var shape, want map[string]interface{}
	if err := json.Unmarshal([]byte(line), &shape); err != nil {
		t.Fatalf("the logged answer is not JSON: %v", err)
	}
	_ = json.Unmarshal([]byte(`{"error_code":14,"error_msg":"Captcha needed","error_data":{"captcha_attempt":1,"captcha_sid":"<3 chars>","captcha_ts":1700000000.5,"redirect_uri":"https://id.vk.ru/not_robot_captcha?domain=<6 chars>&session_token=<18 chars>"}}`), &want)
	if !reflect.DeepEqual(shape, want) {
		t.Errorf("the logged answer:\n%v\nwant\n%v", shape, want)
	}
	if strings.Contains(said, "SESSTOK-FIXTURE") || strings.Contains(said, "SUCCESS-FIXTURE") {
		t.Errorf("a token is in the log:\n%s", said)
	}
}

// A picture: the answer goes back as captcha_sid + captcha_key; the join step too.
func TestTropaCaptchaImageAtTheJoin(t *testing.T) {
	f := newFakeWorkspace(t)
	join := f.answers[wsKeyJoin]
	f.answers[wsKeyJoin] = `{"error_code":14,"error_msg":"Captcha needed","captcha_sid":12345,"captcha_img":"https://api.vk.ru/captcha.php?sid=12345"}`
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		if c.Kind() != "image" || c.SID != "12345" || c.Step != "step5 (vchat.joinConversationByLink)" {
			t.Errorf("the solver got %+v", c)
		}
		f.setAnswer(wsKeyJoin, join)
		return WorkspaceCaptchaAnswer{Key: "abcde"}, nil
	}, time.Second)
	if _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); err != nil {
		t.Fatalf("the mint failed: %v", err)
	}
	joins := f.requestsOf(wsKeyJoin)
	if len(joins) != 2 || joins[1].form.Get("captcha_key") != "abcde" || joins[1].form.Get("captcha_sid") != "12345" || joins[1].form.Get("success_token") != "" {
		t.Fatalf("joins: %d, last %v", len(joins), joins[len(joins)-1].form)
	}
}

// No answer in time: a captcha error (errors.Is) whose cause is the deadline; the step is not
// sent again.
func TestTropaCaptchaTimeout(t *testing.T) {
	f := newFakeWorkspace(t)
	f.answers[wsKeyLogin] = wsCaptchaAnswer
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		<-ctx.Done()
		return WorkspaceCaptchaAnswer{}, ctx.Err()
	}, 100*time.Millisecond)
	_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if !errors.Is(err, ErrWorkspaceCaptcha) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if c, ok := AsWorkspaceCaptcha(err); !ok || c.SID != "777" {
		t.Errorf("the error does not carry the captcha: %+v %v", c, ok)
	}
	if ErrorKind(err) != "captcha" {
		t.Errorf("kind %q", ErrorKind(err))
	}
	if !strings.Contains(err.Error(), "not answered (timed out)") {
		t.Errorf("text %q", err.Error())
	}
	if n := len(f.requestsOf(wsKeyLogin)); n != 1 {
		t.Errorf("%d logins, want 1", n)
	}
}

// A solver that never returns is left at the timeout all the same.
func TestTropaCaptchaSolverThatHangs(t *testing.T) {
	f := newFakeWorkspace(t)
	f.answers[wsKeyLogin] = wsCaptchaAnswer
	release := make(chan struct{})
	defer close(release)
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		<-release
		return WorkspaceCaptchaAnswer{}, errors.New("late")
	}, 100*time.Millisecond)
	start := time.Now()
	_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

// VK asks again after every answer: the step fails after the allowed answers.
func TestTropaCaptchaAskedAgain(t *testing.T) {
	f := newFakeWorkspace(t)
	f.answers[wsKeyLogin] = wsCaptchaAnswer
	var asked atomic.Int32
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		asked.Add(1)
		return WorkspaceCaptchaAnswer{SuccessToken: "x"}, nil
	}, time.Second)
	_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if !errors.Is(err, ErrWorkspaceCaptcha) || !errors.Is(err, ErrCaptchaAgain) {
		t.Fatalf("err %v", err)
	}
	if asked.Load() != tropaCaptchaMaxAnswers || len(f.requestsOf(wsKeyLogin)) != tropaCaptchaMaxAnswers+1 {
		t.Errorf("asked %d, logins %d", asked.Load(), len(f.requestsOf(wsKeyLogin)))
	}
}

// The creation of a call: a captcha on its first sending is answered and the creation sent
// again under the same conversation id.
func TestTropaCaptchaAtTheCreation(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	create := f.answers[wsKeyCreate]
	f.answers[wsKeyCreate] = wsCaptchaAnswer
	useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
		f.setAnswer(wsKeyCreate, create)
		return WorkspaceCaptchaAnswer{SuccessToken: "S"}, nil
	}, time.Second)
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatalf("the creation failed: %v", err)
	}
	cs := f.requestsOf(wsKeyCreate)
	if len(cs) != 2 || cs[1].form.Get("success_token") != "S" || cs[0].form.Get("conversationId") != cs[1].form.Get("conversationId") {
		t.Fatalf("creations: %d", len(cs))
	}
}

type testHook struct {
	posed atomic.Bool
	c     WorkspaceCaptcha
	want  string
}

func (h *testHook) Ask(step string) *WorkspaceCaptcha {
	if !h.posed.CompareAndSwap(false, true) {
		return nil
	}
	c := h.c
	return &c
}
func (h *testHook) Check(c WorkspaceCaptcha, a WorkspaceCaptchaAnswer) bool {
	return a.SuccessToken == h.want
}

// The stand-in captcha: posed instead of the first okcdn step, nothing sent for it; a right
// answer sends the step as it was, a wrong one fails it.
func TestTropaCaptchaTestHook(t *testing.T) {
	for _, right := range []bool{true, false} {
		right := right
		t.Run(map[bool]string{true: "right", false: "wrong"}[right], func(t *testing.T) { testTropaCaptchaTestHook(t, right) })
	}
}

func testTropaCaptchaTestHook(t *testing.T, right bool) {
	{
		f := newFakeWorkspace(t)
		answer := "wrong"
		if right {
			answer = "RIGHT"
		}
		useSolver(t, func(ctx context.Context, c WorkspaceCaptcha) (WorkspaceCaptchaAnswer, error) {
			if c.Step != "step4 (auth.anonymLogin)" || c.RedirectURI == "" {
				t.Errorf("the solver got %+v", c)
			}
			if n := len(f.requestsOf(wsKeyLogin)); n != 0 {
				t.Errorf("the step was sent before the test captcha was answered (%d)", n)
			}
			return WorkspaceCaptchaAnswer{SuccessToken: answer}, nil
		}, time.Second)
		SetWorkspaceCaptchaTestHook(&testHook{c: WorkspaceCaptcha{RedirectURI: "http://127.0.0.1:1/x"}, want: "RIGHT"})
		_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
		logins := f.requestsOf(wsKeyLogin)
		if right {
			if err != nil || len(logins) != 1 || logins[0].form.Get("success_token") != "" {
				t.Errorf("right: err %v, logins %d", err, len(logins))
			}
		} else if !errors.Is(err, ErrCaptchaWrongAnswer) || len(logins) != 0 {
			t.Errorf("wrong: err %v, logins %d", err, len(logins))
		}
	}
}

// With no solver the hook poses nothing and a captcha is the author's error.
func TestTropaCaptchaNoSolverAsBefore(t *testing.T) {
	f := newFakeWorkspace(t)
	f.answers[wsKeyLogin] = wsCaptchaAnswer
	SetWorkspaceCaptchaTestHook(&testHook{c: WorkspaceCaptcha{Img: "x"}})
	t.Cleanup(func() { SetWorkspaceCaptchaTestHook(nil) })
	_, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
	if !errors.Is(err, ErrWorkspaceCaptcha) || !strings.Contains(err.Error(), "not solved on this path") {
		t.Fatalf("err %v", err)
	}
	if !errors.Is(LastWorkspaceMintError(), ErrWorkspaceCaptcha) {
		t.Errorf("the last mint error is %v", LastWorkspaceMintError())
	}
}

func TestTropaErrorKind(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&workspaceCaptchaError{step: "s"}, "captcha"},
		{workspaceStep("step5 (x)", &workspaceRefusal{step: "step5 (x)", service: "okcdn error", code: 1}), "link"},
		{&workspaceRefusal{step: "step1 (auth/guest)", service: "status", code: 1}, "server"},
		{&workspaceNotJSON{status: 502}, "server"},
		{workspaceStep("step1", workspaceTransport(errors.New("dial tcp: no such host"))), "network"},
		{&CallUnavailableError{Code: 954}, "link"},
		{errors.New("TURN allocate: error 486: quota"), "quota"},
		{errors.New("something"), ""},
	}
	for _, c := range cases {
		if got := ErrorKind(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

// The peer's handshakes behind allocated relays: failures alone make it
// unanswered; one success, a reset, or only our own cancels do not.
func TestTropaPeerUnanswered(t *testing.T) {
	ResetWorkspaceMintError()
	t.Cleanup(ResetWorkspaceMintError)
	if PeerUnanswered() {
		t.Fatal("unanswered with no handshake at all")
	}
	tropaNotePeerHandshake(fmt.Errorf("srtp handshake: %w", context.Canceled))
	if PeerUnanswered() {
		t.Fatal("our own cancel counted as the server's silence")
	}
	tropaNotePeerHandshake(fmt.Errorf("srtp handshake: %w", context.DeadlineExceeded))
	if !PeerUnanswered() {
		t.Fatal("a failed handshake did not count")
	}
	tropaNotePeerHandshake(nil)
	if PeerUnanswered() {
		t.Fatal("unanswered after the server answered")
	}
	ResetWorkspaceMintError()
	tropaNotePeerHandshake(errors.New("dtls: x"))
	if !PeerUnanswered() {
		t.Fatal("the reset did not forget the answer")
	}
	ResetWorkspaceMintError()
	if PeerUnanswered() {
		t.Fatal("the reset did not forget the failures")
	}
}
