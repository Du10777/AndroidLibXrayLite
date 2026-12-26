package libv2ray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cacggghp/vk-turn-proxy/pkg/proxy"
)

func turnStatus(t *testing.T) tropaTurnStatus {
	t.Helper()
	var st tropaTurnStatus
	if err := json.Unmarshal([]byte(TropaTurnStatus()), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// capID is the id of the captcha the status shows.
func capID(t *testing.T) int64 {
	t.Helper()
	c := turnStatus(t).Captcha
	if c == nil {
		t.Fatalf("no captcha in the status %s", TropaTurnStatus())
	}
	return c.ID
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; status %s", what, TropaTurnStatus())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// linkRunner is a session body that only resolves the link (tropaTurnCreateLink is faked).
func linkRunner(s *tropaTurnSession) {
	s.set("link", "")
	if _, _, err := s.resolveLink(false); err != nil {
		s.fail("error", err, "link")
		return
	}
	s.set("up", "")
}

// fakeCoreCaptcha does what the core does with a captcha: hands it to the solver under a
// timeout and wraps a failure as a captcha error.
func fakeCoreCaptcha(c proxy.WorkspaceCaptcha, timeout time.Duration) (proxy.WorkspaceCaptchaAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	a, err := tropaTurnSolver(ctx, c)
	if err != nil {
		return a, fmt.Errorf("%w: %w", proxy.ErrWorkspaceCaptcha, err)
	}
	return a, nil
}

func withFakes(t *testing.T, create func() (string, error)) {
	t.Helper()
	oldR, oldC := tropaTurnRunner, tropaTurnCreateLink
	tropaTurnRunner, tropaTurnCreateLink = linkRunner, create
	t.Cleanup(func() {
		TropaTurnStop()
		tropaTurnRunner, tropaTurnCreateLink = oldR, oldC
	})
}

func startTurn(t *testing.T, extra string) {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(TropaTurnStop) // before the dir is removed: the session may still write its link there
	p := fmt.Sprintf(`{"server":"127.0.0.1:56000","listen":%q,"cache_dir":%q,"new_link":true%s}`, freeUDP(t), dir, extra)
	if err := TropaTurnStart(p); err != nil {
		t.Fatal(err)
	}
}

// captcha -> status -> answer -> the step goes on with the answer.
func TestTurnCaptchaStatusAndAnswer(t *testing.T) {
	got := make(chan proxy.WorkspaceCaptchaAnswer, 1)
	withFakes(t, func() (string, error) {
		a, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "step4 (auth.anonymLogin)", RedirectURI: "https://id.vk.ru/not_robot_captcha?x=1", SID: "7"}, 5*time.Second)
		got <- a
		if err != nil {
			return "", err
		}
		return "https://calls.myteam.mail.ru/join/abc", nil
	})
	if err := TropaTurnSolveCaptcha(1, "early"); err == nil {
		t.Error("an answer with nothing running was taken")
	}
	startTurn(t, "")
	waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
	st := turnStatus(t)
	if st.State != "link" || st.Captcha == nil || st.Captcha.Kind != "redirect" || st.Captcha.URL != "https://id.vk.ru/not_robot_captcha?x=1" || st.Captcha.Step != "step4 (auth.anonymLogin)" {
		t.Fatalf("status %+v / %+v", st, st.Captcha)
	}
	if err := TropaTurnSolveCaptcha(capID(t), "   "); err == nil {
		t.Error("an empty answer was taken")
	}
	answered := capID(t)
	if err := TropaTurnSolveCaptcha(answered, "TOKEN"); err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.SuccessToken != "TOKEN" || a.Key != "" {
		t.Errorf("the core got %+v", a)
	}
	waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
	st = turnStatus(t)
	if st.CaptchaPending || st.Captcha != nil {
		t.Errorf("the captcha is still shown: %+v", st)
	}
	if err := TropaTurnSolveCaptcha(answered, "again"); !errors.Is(err, errTropaTurnNoCaptcha) {
		t.Errorf("a second answer: %v", err)
	}
}

// An image captcha is answered by its text (Key).
func TestTurnCaptchaImageAnswerIsTheKey(t *testing.T) {
	got := make(chan proxy.WorkspaceCaptchaAnswer, 1)
	withFakes(t, func() (string, error) {
		a, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "s", Img: "https://api.vk.ru/captcha.php?sid=1"}, 5*time.Second)
		got <- a
		return "https://calls.myteam.mail.ru/join/abc", err
	})
	startTurn(t, "")
	waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
	if c := turnStatus(t).Captcha; c == nil || c.Kind != "image" || c.Image == "" || c.URL != "" {
		t.Fatalf("captcha %+v", c)
	}
	_ = TropaTurnSolveCaptcha(capID(t), "q7x2")
	if a := <-got; a.Key != "q7x2" || a.SuccessToken != "" {
		t.Errorf("the core got %+v", a)
	}
}

// No answer in time: the link fails as a captcha.
func TestTurnCaptchaTimeout(t *testing.T) {
	withFakes(t, func() (string, error) {
		_, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "s", RedirectURI: "https://x/"}, 150*time.Millisecond)
		return "", err
	})
	startTurn(t, "")
	waitFor(t, "the error", func() bool { return turnStatus(t).State == "error" })
	st := turnStatus(t)
	if st.LastErrorKind != "captcha" || st.CaptchaPending || !strings.Contains(st.LastError, "deadline") {
		t.Errorf("status %+v", st)
	}
}

// A refusal fails the step as a captcha, at once.
func TestTurnCaptchaRefused(t *testing.T) {
	res := make(chan error, 1)
	withFakes(t, func() (string, error) {
		_, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "s", RedirectURI: "https://x/"}, 5*time.Second)
		res <- err
		return "", err
	})
	startTurn(t, "")
	waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
	if err := TropaTurnRefuseCaptcha(capID(t)); err != nil {
		t.Fatal(err)
	}
	if err := <-res; !errors.Is(err, ErrTropaTurnCaptchaRefused) || !errors.Is(err, proxy.ErrWorkspaceCaptcha) {
		t.Errorf("err %v", err)
	}
	waitFor(t, "the error", func() bool { return turnStatus(t).LastErrorKind == "captcha" })
}

// Stop while a captcha waits: the solver returns at once, cancelled.
func TestTurnCaptchaCancelledByStop(t *testing.T) {
	res := make(chan error, 1)
	withFakes(t, func() (string, error) {
		_, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: "s", RedirectURI: "https://x/"}, time.Minute)
		res <- err
		return "", err
	})
	startTurn(t, "")
	waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
	start := time.Now()
	TropaTurnStop()
	select {
	case err := <-res:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the solver did not return on Stop")
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("Stop took %s", time.Since(start))
	}
	if _, err := tropaTurnSolver(context.Background(), proxy.WorkspaceCaptcha{}); !errors.Is(err, errTropaTurnNoSession) {
		t.Errorf("a solver with nothing running: %v", err)
	}
}

// Two captchas at once (two guests minting): shown one after the other.
func TestTurnCaptchaOneAtATime(t *testing.T) {
	withFakes(t, func() (string, error) {
		done := make(chan error, 2)
		for i := 0; i < 2; i++ {
			i := i
			go func() {
				_, err := fakeCoreCaptcha(proxy.WorkspaceCaptcha{Step: fmt.Sprint("s", i), RedirectURI: "https://x/"}, 5*time.Second)
				done <- err
			}()
		}
		for i := 0; i < 2; i++ {
			if err := <-done; err != nil {
				return "", err
			}
		}
		return "https://calls.myteam.mail.ru/join/abc", nil
	})
	startTurn(t, "")
	for i := 0; i < 2; i++ {
		waitFor(t, "a captcha", func() bool { return turnStatus(t).CaptchaPending })
		if err := TropaTurnSolveCaptcha(capID(t), fmt.Sprint("T", i)); err != nil {
			t.Fatalf("answer %d: %v", i, err)
		}
	}
	waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
}

func TestTurnLastErrorKind(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"network", &proxy.WorkspaceNetworkError{Kind: "no such host", Err: errors.New("dial: no such host")}, "network"},
		{"captcha", fmt.Errorf("x: %w", proxy.ErrWorkspaceCaptcha), "captcha"},
		{"other at the link", errors.New("odd"), "link"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withFakes(t, func() (string, error) { return "", c.err })
			startTurn(t, "")
			waitFor(t, "the error", func() bool { return turnStatus(t).State == "error" })
			if k := turnStatus(t).LastErrorKind; k != c.want {
				t.Errorf("kind %q, want %q", k, c.want)
			}
		})
	}
	if k := tropaTurnErrKind(&tropaTurnBootTimeout{after: time.Second}, "bootstrap"); k != "network" {
		t.Errorf("a bare bootstrap timeout: %q", k)
	}
	if k := tropaTurnErrKind(&tropaTurnBootTimeout{after: time.Second, peerSilent: true}, "bootstrap"); k != "server" {
		t.Errorf("a bootstrap timeout behind relays our server did not answer: %q", k)
	}
	if k := tropaTurnErrKind(&tropaTurnBootTimeout{after: time.Second, stuck: fmt.Errorf("%w", proxy.ErrWorkspaceCaptcha), peerSilent: true}, "bootstrap"); k != "captcha" {
		t.Errorf("a bootstrap stuck on a captcha, the server silent too: %q", k)
	}
	if k := tropaTurnErrKind(&tropaTurnBootTimeout{after: time.Second, stuck: fmt.Errorf("%w", proxy.ErrWorkspaceCaptcha)}, "bootstrap"); k != "captcha" {
		t.Errorf("a bootstrap stuck on a captcha: %q", k)
	}
}

// A busy port: TropaTurnStart fails and the status says port.
func TestTurnLastErrorKindPort(t *testing.T) {
	withFakes(t, func() (string, error) { return "", errors.New("x") })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := fmt.Sprintf(`{"server":"127.0.0.1:56000","listen":%q,"cache_dir":%q}`, pc.LocalAddr().String(), t.TempDir())
	if err := TropaTurnStart(p); err == nil {
		t.Fatal("started on a busy port")
	}
	st := turnStatus(t)
	if st.State != "stopped" || st.LastErrorKind != "port" || st.LastError == "" {
		t.Errorf("status %+v", st)
	}
}

type hangingBooter struct{ ch chan error }

func (b hangingBooter) WaitBootstrap(time.Duration) error { return <-b.ch }

// The bootstrap wait does not count the time a captcha waits for its answer.
func TestTurnBootstrapWaitPausesForCaptcha(t *testing.T) {
	old := tropaTurnBootTick
	tropaTurnBootTick = 10 * time.Millisecond
	defer func() { tropaTurnBootTick = old }()
	s := &tropaTurnSession{params: TropaTurnParams{BootstrapTimeoutMs: 150}, stop: make(chan struct{})}
	s.captcha = &proxy.WorkspaceCaptcha{Step: "s"}
	b := hangingBooter{ch: make(chan error)}
	defer close(b.ch)
	res := make(chan error, 1)
	go func() { res <- s.waitBootstrap(b) }()
	select {
	case err := <-res:
		t.Fatalf("returned while a captcha was pending: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	s.mu.Lock()
	s.captcha = nil
	s.mu.Unlock()
	select {
	case err := <-res:
		var bt *tropaTurnBootTimeout
		if !errors.As(err, &bt) {
			t.Fatalf("err %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no timeout after the captcha")
	}
}

func TestTurnTestCaptchaParam(t *testing.T) {
	p := TropaTurnParams{Server: "a:1", CacheDir: "x", TestCaptcha: "slider"}
	if err := p.normalize(); err == nil {
		t.Error("test_captcha slider was taken")
	}
	p = TropaTurnParams{Server: "a:1", CacheDir: "x"}
	if err := p.normalize(); err != nil || p.CaptchaTimeoutSec != 300 {
		t.Errorf("defaults: %v %d", err, p.CaptchaTimeoutSec)
	}
}

// fakeCoreWithHook does what the core does with the stand-in captcha.
func fakeCoreWithHook() (string, error) {
	s := tropaTurnLive.Load()
	c := s.test.Ask("step4 (auth.anonymLogin)")
	if c == nil {
		return "", errors.New("the test captcha was not posed")
	}
	if s.test.Ask("step5") != nil {
		return "", errors.New("the test captcha was posed twice")
	}
	a, err := fakeCoreCaptcha(*c, 5*time.Second)
	if err != nil {
		return "", err
	}
	if !s.test.Check(*c, a) {
		return "", fmt.Errorf("%w: %w", proxy.ErrWorkspaceCaptcha, proxy.ErrCaptchaWrongAnswer)
	}
	return "https://calls.myteam.mail.ru/join/abc", nil
}

// test_captcha redirect: a local page whose button posts captchaNotRobot.check, answered with a
// success_token as VK answers; that token is the right answer.
func TestTurnTestCaptchaRedirect(t *testing.T) {
	withFakes(t, fakeCoreWithHook)
	startTurn(t, `,"test_captcha":"redirect"`)
	waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
	c := turnStatus(t).Captcha
	if c.Kind != "redirect" || !strings.HasPrefix(c.URL, "http://127.0.0.1:") {
		t.Fatalf("captcha %+v", c)
	}
	resp, err := http.Get(c.URL)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "captchaNotRobot.check") {
		t.Fatalf("the page does not post the check:\n%s", page)
	}
	u, _ := url.Parse(c.URL)
	resp, err = http.PostForm(u.Scheme+"://"+u.Host+"/method/captchaNotRobot.check?v=5.131", url.Values{"session_token": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	var check struct {
		Response struct {
			Status       string `json:"status"`
			SuccessToken string `json:"success_token"`
		} `json:"response"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&check)
	resp.Body.Close()
	if check.Response.Status != "OK" || check.Response.SuccessToken == "" {
		t.Fatalf("check answered %+v", check)
	}
	if err := TropaTurnSolveCaptcha(capID(t), check.Response.SuccessToken); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
	base := u.Scheme + "://" + u.Host
	TropaTurnStop()
	if _, err := http.Get(base + "/not_robot_captcha"); err == nil {
		t.Error("the test page still answers after Stop")
	}
}

// test_captcha image: a PNG; its digits are the right answer, other text is not.
func TestTurnTestCaptchaImage(t *testing.T) {
	for _, right := range []bool{true, false} {
		t.Run(fmt.Sprint("right=", right), func(t *testing.T) {
			withFakes(t, fakeCoreWithHook)
			startTurn(t, `,"test_captcha":"image"`)
			waitFor(t, "the captcha", func() bool { return turnStatus(t).CaptchaPending })
			c := turnStatus(t).Captcha
			if c.Kind != "image" {
				t.Fatalf("captcha %+v", c)
			}
			resp, err := http.Get(c.Image)
			if err != nil {
				t.Fatal(err)
			}
			img, err := png.Decode(resp.Body)
			resp.Body.Close()
			if err != nil || img.Bounds().Dx() < 100 {
				t.Fatalf("the picture: %v", err)
			}
			answer := "nope"
			if right {
				answer = tropaTurnLive.Load().test.text
			}
			_ = TropaTurnSolveCaptcha(c.ID, answer)
			if right {
				waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
			} else {
				waitFor(t, "the error", func() bool { return turnStatus(t).State == "error" })
				if k := turnStatus(t).LastErrorKind; k != "captcha" {
					t.Errorf("kind %q", k)
				}
			}
		})
	}
}

// Without test_captcha nothing is posed and no page is served.
func TestTurnNoTestCaptchaByDefault(t *testing.T) {
	withFakes(t, func() (string, error) {
		if s := tropaTurnLive.Load(); s == nil || s.test != nil {
			return "", errors.New("a test captcha without the parameter")
		}
		return "https://calls.myteam.mail.ru/join/abc", nil
	})
	startTurn(t, "")
	waitFor(t, "up", func() bool { return turnStatus(t).State == "up" })
}
