// Package portal serves the user-facing pages on the proxy host: login,
// logout, the e-resource menu and error pages.
package portal

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/OtCloudCompany/kubuniproxy/internal/abuse"
	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
)

//go:embed templates/*.html
var templateFS embed.FS

var pages = func() map[string]*template.Template {
	m := map[string]*template.Template{}
	for _, name := range []string{"login", "menu", "message"} {
		m[name] = template.Must(template.ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html"))
	}
	return m
}()

// Cookie names.
const (
	SessionCookie = "kp_session"
	csrfCookie    = "kp_csrf"
)

// ResolveTarget turns a requested start URL (from ?url= or ?qurl=) into
// the URL to redirect to after login. It returns an error for targets that
// are not allowed.
type ResolveTarget func(ctx context.Context, target string) (string, error)

// Options configure the portal.
type Options struct {
	ProxyHost   string // cookie domain for the session cookie
	Institution string
	// Secure marks cookies Secure; set it whenever users reach the proxy
	// over HTTPS.
	Secure    bool
	Backends  []auth.Backend
	Sessions  *session.Manager
	Limiter   *abuse.LoginLimiter
	Resources []config.Resource
	// Resolve may be nil, in which case users land on the menu after login.
	Resolve ResolveTarget
	Logger  *slog.Logger
}

// Portal is the HTTP handler for the proxy host's own pages.
type Portal struct {
	opts Options
	mux  *http.ServeMux
}

// New returns a portal handler.
func New(opts Options) *Portal {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Institution == "" {
		opts.Institution = "Library e-resources"
	}
	p := &Portal{opts: opts, mux: http.NewServeMux()}
	p.mux.HandleFunc("GET /login", p.loginPage)
	p.mux.HandleFunc("POST /login", p.loginSubmit)
	p.mux.HandleFunc("POST /logout", p.logout)
	p.mux.HandleFunc("GET /{$}", p.menu)
	return p
}

// ServeHTTP implements http.Handler. Cross-origin POSTs (including from
// proxied publisher pages on sibling subdomains) are refused before any
// handler runs; forms also carry a CSRF token.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		p.message(w, r, http.StatusForbidden, "Request refused", "This form was sent from another site. Go back to the login page and try again.")
		return
	}
	p.mux.ServeHTTP(w, r)
}

// CurrentSession returns the session for the request's cookie, if any.
func (p *Portal) CurrentSession(r *http.Request) (*session.Session, bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, false
	}
	return p.opts.Sessions.Get(c.Value)
}

type pageData struct {
	Title       string
	Institution string
	User        *auth.User
	CSRF        string
	Error       string
	Message     string
	Username    string
	Target      string
	Resources   []config.Resource
}

func (p *Portal) render(w http.ResponseWriter, status int, page string, d pageData) {
	d.Institution = p.opts.Institution
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages[page].ExecuteTemplate(w, "layout", d); err != nil {
		p.opts.Logger.Error("render page", "page", page, "err", err)
	}
}

func (p *Portal) message(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	d := pageData{Title: title, Message: msg}
	if s, ok := p.CurrentSession(r); ok {
		d.User, d.CSRF = &s.User, s.CSRFToken
	}
	p.render(w, status, "message", d)
}

// targetFrom reads the requested start URL: ?url= takes the rest of the
// raw query verbatim (EZproxy behaviour, so unencoded targets with their
// own & parameters survive); ?qurl= is a normal URL-encoded parameter.
func targetFrom(r *http.Request) string {
	raw := r.URL.RawQuery
	if rest, ok := strings.CutPrefix(raw, "url="); ok {
		return decodeIfEncoded(rest)
	}
	if i := strings.Index(raw, "&url="); i >= 0 {
		return decodeIfEncoded(raw[i+len("&url="):])
	}
	return r.URL.Query().Get("qurl")
}

// decodeIfEncoded unescapes a ?url= value that was URL-encoded as a whole
// (it starts "http%3A" or "https%3A"), as links built by templates are.
func decodeIfEncoded(v string) string {
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "http%3a") || strings.HasPrefix(l, "https%3a") {
		if d, err := url.QueryUnescape(v); err == nil {
			return d
		}
	}
	return v
}

func (p *Portal) redirectAfterLogin(w http.ResponseWriter, r *http.Request, target string) {
	if target != "" && p.opts.Resolve != nil {
		dest, err := p.opts.Resolve(r.Context(), target)
		if err == nil {
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		p.opts.Logger.Info("login target refused", "target", target, "err", err)
		p.message(w, r, http.StatusForbidden, "Resource not available",
			"The library does not provide access to that address through this service.")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Portal) loginPage(w http.ResponseWriter, r *http.Request) {
	target := targetFrom(r)
	if _, ok := p.CurrentSession(r); ok {
		p.redirectAfterLogin(w, r, target)
		return
	}
	p.showLogin(w, http.StatusOK, target, "", "")
}

func (p *Portal) showLogin(w http.ResponseWriter, status int, target, username, errMsg string) {
	token := session.NewToken()
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is set whenever the proxy is served over HTTPS
		Name: csrfCookie, Value: token, Path: "/login",
		HttpOnly: true, Secure: p.opts.Secure, SameSite: http.SameSiteStrictMode,
	})
	p.render(w, status, "login", pageData{
		Title: "Log in", CSRF: token, Target: target, Username: username, Error: errMsg,
	})
}

func validToken(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (p *Portal) loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	target := r.PostForm.Get("url")
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")

	c, err := r.Cookie(csrfCookie)
	if err != nil || !validToken(c.Value, r.PostForm.Get("csrf")) {
		p.showLogin(w, http.StatusForbidden, target, username,
			"Your login form expired. Please try again.")
		return
	}

	ip := clientIP(r)
	switch p.opts.Limiter.Allow(ip, username) {
	case abuse.TooManyFromIP:
		p.showLogin(w, http.StatusTooManyRequests, target, username,
			"Too many login attempts from your network. Wait a minute and try again.")
		return
	case abuse.UsernameLocked:
		p.showLogin(w, http.StatusTooManyRequests, target, username,
			"This account is temporarily locked after repeated failed logins. Try again in 15 minutes.")
		return
	}

	user, err := p.authenticate(r.Context(), auth.Credentials{Username: username, Password: password})
	switch {
	case errors.Is(err, auth.ErrDisabled):
		p.opts.Logger.Info("login refused: disabled", "username", username, "ip", ip)
		p.showLogin(w, http.StatusForbidden, target, username,
			"Your account is disabled. Please contact the library.")
		return
	case err != nil:
		locked := p.opts.Limiter.Failure(username)
		p.opts.Logger.Info("login failed", "username", username, "ip", ip, "locked", locked, "err", err)
		p.showLogin(w, http.StatusUnauthorized, target, username, "Incorrect username or password.")
		return
	}
	p.opts.Limiter.Success(username)

	// Any session the browser already had ends here; the new session gets
	// a fresh id.
	if old, err := r.Cookie(SessionCookie); err == nil {
		p.opts.Sessions.Destroy(old.Value)
	}
	s := p.opts.Sessions.Create(user, ip)
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is set whenever the proxy is served over HTTPS
		Name: SessionCookie, Value: s.ID, Path: "/", Domain: p.opts.ProxyHost,
		HttpOnly: true, Secure: p.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // expires the cookie; Secure follows the listener
		Name: csrfCookie, Path: "/login", MaxAge: -1,
		HttpOnly: true, Secure: p.opts.Secure, SameSite: http.SameSiteStrictMode,
	})
	p.opts.Logger.Info("login", "user", user.ID, "ip", ip)
	p.redirectAfterLogin(w, r, target)
}

// authenticate tries each backend in order. A backend's
// ErrInvalidCredentials moves on to the next one; any other result stops.
func (p *Portal) authenticate(ctx context.Context, c auth.Credentials) (auth.User, error) {
	if c.Username == "" || c.Password == "" {
		return auth.User{}, auth.ErrInvalidCredentials
	}
	for _, b := range p.opts.Backends {
		u, err := b.Authenticate(ctx, c)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			continue
		}
		return u, err
	}
	return auth.User{}, auth.ErrInvalidCredentials
}

func (p *Portal) logout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if s, ok := p.CurrentSession(r); ok {
		if err := r.ParseForm(); err != nil || !validToken(s.CSRFToken, r.PostForm.Get("csrf")) {
			p.message(w, r, http.StatusForbidden, "Request refused", "Your session form expired. Please try again.")
			return
		}
		p.opts.Sessions.Destroy(s.ID)
		p.opts.Logger.Info("logout", "user", s.User.ID)
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // expires the cookie; Secure follows the listener
		Name: SessionCookie, Path: "/", Domain: p.opts.ProxyHost, MaxAge: -1,
		HttpOnly: true, Secure: p.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	p.render(w, http.StatusOK, "message", pageData{Title: "Logged out", Message: "You have logged out."})
}

func (p *Portal) menu(w http.ResponseWriter, r *http.Request) {
	s, ok := p.CurrentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	res := make([]config.Resource, 0, len(p.opts.Resources))
	for _, rc := range p.opts.Resources {
		if _, err := url.Parse(rc.URL); err == nil {
			res = append(res, rc)
		}
	}
	p.render(w, http.StatusOK, "menu", pageData{
		Title: "E-resources", User: &s.User, CSRF: s.CSRFToken, Resources: res,
	})
}
