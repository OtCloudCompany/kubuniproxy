package portal

import (
	"context"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/OtCloudCompany/kubuniproxy/internal/abuse"
	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
)

// fakeBackend accepts alice/correct-horse and reports bob as disabled.
type fakeBackend struct{}

func (fakeBackend) Name() string { return "fake" }
func (fakeBackend) Authenticate(_ context.Context, c auth.Credentials) (auth.User, error) {
	switch {
	case c.Username == "alice" && c.Password == "correct-horse":
		return auth.User{ID: "fake:alice", Username: "alice"}, nil
	case c.Username == "bob" && c.Password == "correct-horse":
		return auth.User{}, auth.ErrDisabled
	}
	return auth.User{}, auth.ErrInvalidCredentials
}

type env struct {
	srv      *httptest.Server
	client   *http.Client
	sessions *session.Manager
}

func newEnv(t *testing.T, resolve ResolveTarget) *env {
	t.Helper()
	sessions := session.NewManager(session.Options{IdleTimeout: 3600e9, AbsoluteTimeout: 7200e9})
	p := New(Options{
		ProxyHost: "127.0.0.1",
		Backends:  []auth.Backend{fakeBackend{}},
		Sessions:  sessions,
		Limiter:   abuse.NewLoginLimiter(abuse.LoginLimiterOptions{}),
		Resources: []config.Resource{{Name: "arXiv", URL: "https://arxiv.org/"}},
		Resolve:   resolve,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &env{srv: srv, client: client, sessions: sessions}
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.srv.URL+path, nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *env) post(t *testing.T, path string, form url.Values, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func csrfFrom(t *testing.T, body string) string {
	t.Helper()
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf field in page:\n%s", body)
	}
	return m[1]
}

func (e *env) login(t *testing.T, user, pass, target string) (*http.Response, string) {
	t.Helper()
	_, body := e.get(t, "/login")
	return e.post(t, "/login", url.Values{
		"csrf": {csrfFrom(t, body)}, "username": {user}, "password": {pass}, "url": {target},
	}, nil)
}

func sessionCookie(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	return nil
}

func TestLoginLogout(t *testing.T) {
	e := newEnv(t, nil)

	resp, _ := e.get(t, "/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("menu without session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, _ = e.login(t, "alice", "correct-horse", "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	c := sessionCookie(resp)
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Domain != "127.0.0.1" {
		t.Fatalf("session cookie = %+v", c)
	}

	resp, body := e.get(t, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "arXiv") {
		t.Fatalf("menu: %d\n%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `/login?url=https%3a%2f%2farxiv.org%2f`) {
		t.Errorf("menu link not as expected:\n%s", body)
	}

	// Logout without the session's CSRF token is refused.
	resp, _ = e.post(t, "/logout", url.Values{"csrf": {"wrong"}}, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout with bad token: %d", resp.StatusCode)
	}
	resp, _ = e.post(t, "/logout", url.Values{"csrf": {csrfFrom(t, body)}}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if len(e.sessions.List()) != 0 {
		t.Fatal("session survived logout")
	}
}

func TestLoginFailures(t *testing.T) {
	e := newEnv(t, nil)
	tests := []struct {
		user, pass string
		status     int
		msg        string
	}{
		{"alice", "wrong", http.StatusUnauthorized, "Incorrect username or password."},
		{"nobody", "correct-horse", http.StatusUnauthorized, "Incorrect username or password."},
		{"alice", "", http.StatusUnauthorized, "Incorrect username or password."},
		{"bob", "correct-horse", http.StatusForbidden, "Your account is disabled."},
	}
	for _, tt := range tests {
		resp, body := e.login(t, tt.user, tt.pass, "")
		if resp.StatusCode != tt.status || !strings.Contains(body, tt.msg) {
			t.Errorf("%s/%s: %d, body lacks %q", tt.user, tt.pass, resp.StatusCode, tt.msg)
		}
		if sessionCookie(resp) != nil {
			t.Errorf("%s/%s: session cookie set on failure", tt.user, tt.pass)
		}
	}
}

func TestLoginLockout(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 5; i++ {
		e.login(t, "alice", "wrong", "")
	}
	resp, body := e.login(t, "alice", "correct-horse", "")
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "temporarily locked") {
		t.Fatalf("after 5 failures: %d\n%s", resp.StatusCode, body)
	}
}

func TestLoginRequiresCSRFToken(t *testing.T) {
	e := newEnv(t, nil)
	e.get(t, "/login") // sets the csrf cookie
	resp, body := e.post(t, "/login", url.Values{
		"csrf": {"forged"}, "username": {"alice"}, "password": {"correct-horse"},
	}, nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "form expired") {
		t.Fatalf("forged token: %d", resp.StatusCode)
	}
	if sessionCookie(resp) != nil {
		t.Fatal("session created without a valid CSRF token")
	}
}

func TestCrossOriginPostRefused(t *testing.T) {
	e := newEnv(t, nil)
	_, body := e.get(t, "/login")
	resp, _ := e.post(t, "/login", url.Values{
		"csrf": {csrfFrom(t, body)}, "username": {"alice"}, "password": {"correct-horse"},
	}, map[string]string{"Sec-Fetch-Site": "same-site"}) // e.g. from a proxied publisher page
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST: %d, want 403", resp.StatusCode)
	}
}

func TestSessionFixation(t *testing.T) {
	e := newEnv(t, nil)
	u, _ := url.Parse(e.srv.URL)
	e.client.Jar.SetCookies(u, []*http.Cookie{{Name: SessionCookie, Value: "attacker-chosen"}})
	resp, _ := e.login(t, "alice", "correct-horse", "")
	c := sessionCookie(resp)
	if c == nil || c.Value == "attacker-chosen" {
		t.Fatalf("session id not replaced at login: %+v", c)
	}
}

func TestNewLoginReplacesOldSession(t *testing.T) {
	e := newEnv(t, nil)
	e.login(t, "alice", "correct-horse", "")
	// A second login form posted from the same browser (for example from a
	// tab opened before the first login).
	u, _ := url.Parse(e.srv.URL + "/login")
	e.client.Jar.SetCookies(u, []*http.Cookie{{Name: csrfCookie, Value: "tok", Path: "/login"}})
	e.post(t, "/login", url.Values{"csrf": {"tok"}, "username": {"alice"}, "password": {"correct-horse"}}, nil)
	if n := len(e.sessions.List()); n != 1 {
		t.Fatalf("%d sessions after logging in twice in one browser, want 1", n)
	}
}

func TestTargetRedirect(t *testing.T) {
	resolve := func(_ context.Context, target string) (string, error) {
		if strings.HasPrefix(target, "https://arxiv.org/") {
			return "https://arxiv-org.proxy.example" + strings.TrimPrefix(target, "https://arxiv.org"), nil
		}
		return "", errors.New("not whitelisted")
	}
	e := newEnv(t, resolve)

	// The ?url= form shows the raw target on the login page.
	_, body := e.get(t, "/login?url=https://arxiv.org/abs/1234?x=1&y=2")
	if !strings.Contains(html.UnescapeString(body), `value="https://arxiv.org/abs/1234?x=1&y=2"`) {
		t.Fatalf("raw ?url= target not preserved:\n%s", body)
	}

	resp, _ := e.login(t, "alice", "correct-horse", "https://arxiv.org/abs/1234?x=1&y=2")
	if got := resp.Header.Get("Location"); got != "https://arxiv-org.proxy.example/abs/1234?x=1&y=2" {
		t.Fatalf("redirect = %q", got)
	}

	// Already logged in: /login?qurl= redirects straight away.
	resp, _ = e.get(t, "/login?qurl="+url.QueryEscape("https://arxiv.org/list"))
	if got := resp.Header.Get("Location"); got != "https://arxiv-org.proxy.example/list" {
		t.Fatalf("qurl redirect = %q (status %d)", got, resp.StatusCode)
	}

	// Template-built links arrive fully encoded.
	resp, _ = e.get(t, "/login?url=https%3a%2f%2farxiv.org%2f")
	if got := resp.Header.Get("Location"); got != "https://arxiv-org.proxy.example/" {
		t.Fatalf("encoded url redirect = %q", got)
	}

	resp, body = e.get(t, "/login?url=https://evil.example/")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "does not provide access") {
		t.Fatalf("non-whitelisted target: %d", resp.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil)
	resp, _ := e.get(t, "/login")
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
}
