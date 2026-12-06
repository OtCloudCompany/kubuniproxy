package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
	"github.com/OtCloudCompany/kubuniproxy/internal/rewrite"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
)

// ErrNotWhitelisted is returned for targets the library does not provide.
var ErrNotWhitelisted = errors.New("proxy: host is not a configured resource")

// Options configure an Engine.
type Options struct {
	ProxyHost string // the proxy's own hostname
	Secure    bool   // users reach the proxy over HTTPS
	Mapper    *hostmap.Mapper
	Whitelist *Whitelist
	Sessions  *session.Manager
	Egress    *Egress
	Logger    *slog.Logger
}

// Engine serves proxied publisher hosts (proxy by hostname).
type Engine struct {
	opts Options
	rp   *httputil.ReverseProxy
}

// NewEngine returns a proxy engine.
func NewEngine(opts Options) *Engine {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	e := &Engine{opts: opts}
	e.rp = &httputil.ReverseProxy{
		Rewrite:        e.rewrite,
		Transport:      opts.Egress.Transport(),
		ModifyResponse: e.modifyResponse,
		ErrorHandler:   e.errorHandler,
		ErrorLog:       slog.NewLogLogger(opts.Logger.Handler(), slog.LevelWarn),
	}
	return e
}

type ctxKey struct{}

// reqState travels with each proxied request.
type reqState struct {
	session *session.Session
	origin  hostmap.Origin
	public  publicBase
}

// publicBase is how the user's browser reaches the proxy: scheme and an
// optional ":port" taken from the incoming request.
type publicBase struct {
	scheme string
	port   string // "" or ":8081"
}

func (e *Engine) publicBase(r *http.Request) publicBase {
	b := publicBase{scheme: "http"}
	if e.opts.Secure {
		b.scheme = "https"
	}
	if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
		defaultPort := (b.scheme == "https" && port == "443") || (b.scheme == "http" && port == "80")
		if !defaultPort {
			b.port = ":" + port
		}
	}
	return b
}

func (b publicBase) url(host, pathQuery string) string {
	return b.scheme + "://" + host + b.port + pathQuery
}

// ProxyURL turns a publisher URL into its address on the proxy. It is the
// portal's login target resolver.
func (e *Engine) ProxyURL(r *http.Request, target string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("%w: %q", ErrNotWhitelisted, target)
	}
	return e.toProxy(r.Context(), e.publicBase(r), u)
}

// toProxy maps an absolute publisher URL to the proxy, or returns
// ErrNotWhitelisted.
func (e *Engine) toProxy(ctx context.Context, b publicBase, u *url.URL) (string, error) {
	host := strings.ToLower(u.Hostname())
	if !e.opts.Whitelist.Allows(host) || e.isProxyDomain(host) {
		return "", fmt.Errorf("%w: %s", ErrNotWhitelisted, host)
	}
	o := hostmap.Origin{Scheme: u.Scheme, Host: host}
	if p := u.Port(); p != "" {
		o.Port, _ = strconv.Atoi(p)
	}
	ph, err := e.opts.Mapper.ProxyHost(ctx, o)
	if err != nil {
		return "", err
	}
	rest := u.EscapedPath()
	if rest == "" {
		rest = "/"
	}
	if u.RawQuery != "" {
		rest += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		rest += "#" + u.EscapedFragment()
	}
	return b.url(ph, rest), nil
}

func (e *Engine) isProxyDomain(host string) bool {
	return host == e.opts.ProxyHost || strings.HasSuffix(host, "."+e.opts.ProxyHost)
}

// ServeHTTP handles a request for a proxied host.
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == ShimPath && strings.EqualFold(stripPort(r.Host), e.opts.ProxyHost) {
		e.serveShim(w, r)
		return
	}
	origin, err := e.opts.Mapper.Origin(r.Context(), r.Host)
	if err != nil {
		e.page(w, http.StatusNotFound, "Resource not configured",
			"This address is not a resource provided by the library.")
		return
	}
	if !e.opts.Whitelist.Allows(origin.Host) || e.isProxyDomain(origin.Host) {
		e.page(w, http.StatusForbidden, "Resource not available",
			"The library does not provide access to "+origin.Host+" through this service.")
		return
	}

	b := e.publicBase(r)
	var s *session.Session
	if c, err := r.Cookie(session.CookieName); err == nil {
		s, _ = e.opts.Sessions.Get(c.Value)
	}
	if s == nil {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			e.page(w, http.StatusUnauthorized, "Please log in",
				"Your session has ended. Log in again and repeat what you were doing.")
			return
		}
		target := origin.String() + r.URL.RequestURI()
		http.Redirect(w, r, b.url(e.opts.ProxyHost, "/login?qurl="+url.QueryEscape(target)), http.StatusSeeOther)
		return
	}

	ctx := context.WithValue(r.Context(), ctxKey{}, &reqState{session: s, origin: origin, public: b})
	e.rp.ServeHTTP(w, r.WithContext(ctx))
}

func state(ctx context.Context) *reqState {
	st, _ := ctx.Value(ctxKey{}).(*reqState)
	return st
}

// headers that would leak the user's identity or the proxy's internals to
// publishers. Authorization is forwarded: the proxy never sets it, so it
// only carries what the publisher's own scripts send (DSpace's login token).
var dropRequestHeaders = []string{"Cookie", "Forwarded", "Via", "X-Real-Ip", "X-Forwarded-For",
	"X-Forwarded-Host", "X-Forwarded-Proto", "Proxy-Authorization"}

func (e *Engine) rewrite(pr *httputil.ProxyRequest) {
	st := state(pr.In.Context())
	o := st.origin
	host := o.Host
	if o.Port != 0 {
		host = net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	}
	pr.Out.URL.Scheme = o.Scheme
	pr.Out.URL.Host = host
	pr.Out.Host = host

	// Pages hand proxy URLs back to the publisher, for example DSpace's
	// authorization checks (?uri=<object URL>) and text/uri-list bodies.
	// Map them back to publisher URLs.
	back := rewrite.Text{Map: e.reverseMapper(pr.In.Context())}
	if q := pr.Out.URL.RawQuery; q != "" {
		pr.Out.URL.RawQuery = string(back.Encoded([]byte(q)))
	}
	e.reverseBody(pr.Out, back)

	for _, h := range dropRequestHeaders {
		pr.Out.Header.Del(h)
	}
	// Only ask for encodings the proxy can decode for rewriting, and only
	// when the browser accepts them too (non-rewritable bodies pass through).
	if acceptsGzip(pr.In.Header.Values("Accept-Encoding")) {
		pr.Out.Header.Set("Accept-Encoding", "gzip")
	} else {
		pr.Out.Header.Set("Accept-Encoding", "identity")
	}
	// Cookies the publisher set with Set-Cookie live in the session's jar.
	// Cookies its scripts set in the browser (bot-check tokens such as
	// aws-waf-token, consent and preferences) arrive from the browser and
	// are passed on, except the proxy's own session cookie. The jar wins on
	// a name clash.
	jar := st.session.Jar.Cookies(pr.Out.URL)
	inJar := make(map[string]bool, len(jar))
	for _, c := range jar {
		inJar[c.Name] = true
		pr.Out.AddCookie(c)
	}
	for _, c := range pr.In.Cookies() {
		if c.Name != session.CookieName && !inJar[c.Name] {
			pr.Out.AddCookie(c) // a request cookie: name and value only
		}
	}
	for _, h := range []string{"Referer", "Origin"} {
		if v := pr.Out.Header.Get(h); v != "" {
			if back, ok := e.toOriginURL(pr.In.Context(), v); ok {
				pr.Out.Header.Set(h, back)
			} else {
				pr.Out.Header.Del(h)
			}
		}
	}
}

// toOriginURL maps a proxy URL (for example a Referer) back to the
// publisher URL.
func (e *Engine) toOriginURL(ctx context.Context, raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	o, err := e.opts.Mapper.Origin(ctx, u.Host)
	if err != nil {
		return "", false
	}
	if raw == u.Scheme+"://"+u.Host { // an Origin header has no path
		return o.String(), true
	}
	return o.String() + u.RequestURI(), true
}

// response headers that would break or be misapplied on the proxy host.
// Content-Security-Policy is dropped because rewritten pages load from
// proxy hosts the publisher's policy does not name.
var dropResponseHeaders = []string{"Set-Cookie", "Strict-Transport-Security", "Public-Key-Pins",
	"Alt-Svc", "Content-Security-Policy", "Content-Security-Policy-Report-Only", "Report-To", "Nel"}

func (e *Engine) modifyResponse(resp *http.Response) error {
	ctx := resp.Request.Context()
	st := state(ctx)
	if cookies := resp.Cookies(); len(cookies) > 0 {
		st.session.Jar.SetCookies(resp.Request.URL, cookies)
	}
	for _, h := range dropResponseHeaders {
		resp.Header.Del(h)
	}
	for _, h := range []string{"Location", "Content-Location"} {
		if v := resp.Header.Get(h); v != "" {
			resp.Header.Set(h, e.rewriteRef(ctx, st.public, resp.Request.URL, v))
		}
	}
	if v := resp.Header.Get("Refresh"); v != "" {
		resp.Header.Set("Refresh", e.rewriteRefresh(ctx, st.public, resp.Request.URL, v))
	}
	t := rewrite.Text{Map: e.originMapper(ctx, st.public)}
	// Origin was mapped back to the publisher on the way in, so a CORS
	// answer naming it must name the proxy origin on the way out.
	if v := resp.Header.Get("Access-Control-Allow-Origin"); v != "" && v != "*" {
		resp.Header.Set("Access-Control-Allow-Origin", t.String(v))
	}
	if vs := resp.Header.Values("Link"); len(vs) > 0 {
		resp.Header.Del("Link")
		for _, v := range vs {
			resp.Header.Add("Link", t.String(v))
		}
	}
	opts := rewrite.HTMLOptions{}
	if wantsShim(resp.Request) && !botCheck(resp) {
		opts.HeadInject = e.shimTag(st.public)
	}
	e.rewriteBody(resp, t, opts)
	e.opts.Logger.Info("proxy",
		"user", st.session.User.ID,
		"method", resp.Request.Method,
		"origin", st.origin.String(),
		"path", resp.Request.URL.Path,
		"status", resp.StatusCode,
		"type", resp.Header.Get("Content-Type"),
		"length", resp.ContentLength,
	)
	return nil
}

// originMapper maps whitelisted publisher origins found in pages to their
// proxy origins.
func (e *Engine) originMapper(ctx context.Context, b publicBase) rewrite.OriginMapper {
	return func(scheme, host string, port int) (string, bool) {
		if !e.opts.Whitelist.Allows(host) || e.isProxyDomain(host) {
			return "", false
		}
		ph, err := e.opts.Mapper.ProxyHost(ctx, hostmap.Origin{Scheme: scheme, Host: host, Port: port})
		if err != nil {
			return "", false
		}
		return b.url(ph, ""), true
	}
}

// reverseMapper maps proxy origins back to publisher origins.
func (e *Engine) reverseMapper(ctx context.Context) rewrite.OriginMapper {
	return func(_, host string, _ int) (string, bool) {
		if !strings.HasSuffix(host, "."+e.opts.ProxyHost) {
			return "", false
		}
		o, err := e.opts.Mapper.Origin(ctx, host)
		if err != nil {
			return "", false
		}
		return o.String(), true
	}
}

// maxReverseBody is the largest request body searched for proxy URLs.
// Uploads are larger and pass through untouched.
const maxReverseBody = 1 << 20

// reverseBody maps proxy URLs back to publisher URLs in small JSON, form
// and uri-list request bodies.
func (e *Engine) reverseBody(r *http.Request, back rewrite.Text) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength > maxReverseBody {
		return
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case mt == "text/uri-list", mt == "application/x-www-form-urlencoded", mt == "text/plain",
		rewrite.Classify(mt) == rewrite.Plain && strings.Contains(mt, "json"):
	default:
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxReverseBody+1))
	if err != nil {
		r.Body = io.NopCloser(errReader{err})
		return
	}
	if len(body) > maxReverseBody { // unknown length and too big: send as is
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		return
	}
	_ = r.Body.Close()
	out := back.Encoded(body)
	r.Body = io.NopCloser(bytes.NewReader(out))
	r.ContentLength = int64(len(out))
	r.Header.Set("Content-Length", strconv.Itoa(len(out)))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(out)), nil }
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// rewriteBody replaces resp.Body with a stream that rewrites publisher
// links, for HTML, CSS, JavaScript and JSON. Other bodies, partial
// content and bodies in encodings the proxy cannot decode pass through.
func (e *Engine) rewriteBody(resp *http.Response, t rewrite.Text, opts rewrite.HTMLOptions) {
	kind := rewrite.Classify(resp.Header.Get("Content-Type"))
	if kind == rewrite.None || resp.Request.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified ||
		resp.StatusCode == http.StatusPartialContent {
		return
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	gz := false
	switch enc {
	case "", "identity":
	case "gzip", "x-gzip":
		gz = true
	default:
		return // e.g. br, which we never ask for
	}

	upstream := resp.Body
	pr, pw := io.Pipe()
	go func() {
		defer upstream.Close()
		var src io.Reader = upstream
		if gz {
			zr, err := gzip.NewReader(upstream)
			if err != nil {
				if errors.Is(err, io.EOF) { // empty body
					_ = pw.Close()
					return
				}
				pw.CloseWithError(err)
				return
			}
			defer zr.Close()
			src = zr
		}
		var err error
		if kind == rewrite.Markup {
			err = rewrite.HTML(pw, src, t, opts)
		} else {
			err = t.Copy(pw, src)
		}
		pw.CloseWithError(err)
	}()
	resp.Body = &pipeBody{PipeReader: pr, upstream: upstream}
	resp.ContentLength = -1
	for _, h := range []string{"Content-Length", "Content-Encoding", "Content-Md5", "Accept-Ranges"} {
		resp.Header.Del(h)
	}
}

// pipeBody closes the upstream body too, so a browser that goes away
// stops the rewriting goroutine.
type pipeBody struct {
	*io.PipeReader
	upstream io.Closer
}

func (b *pipeBody) Close() error {
	_ = b.upstream.Close()
	return b.PipeReader.Close()
}

// acceptsGzip reports whether Accept-Encoding values allow gzip.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") && strings.TrimSpace(name) != "*" {
				continue
			}
			q := strings.ReplaceAll(strings.ToLower(params), " ", "")
			if q == "q=0" || q == "q=0.0" || q == "q=0.00" || q == "q=0.000" {
				continue
			}
			return true
		}
	}
	return false
}

// rewriteRef resolves ref against base and maps it to the proxy when the
// target is whitelisted. Other URLs are returned unchanged (absolute), so
// the browser leaves the proxy for sites the library does not provide.
func (e *Engine) rewriteRef(ctx context.Context, b publicBase, base *url.URL, ref string) string {
	u, err := base.Parse(ref)
	if err != nil {
		return ref
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ref
	}
	if p, err := e.toProxy(ctx, b, u); err == nil {
		return p
	}
	return u.String()
}

// rewriteRefresh rewrites the URL in a "5; url=..." Refresh header.
func (e *Engine) rewriteRefresh(ctx context.Context, b publicBase, base *url.URL, v string) string {
	i := strings.Index(strings.ToLower(v), "url=")
	if i < 0 {
		return v
	}
	target := strings.Trim(strings.TrimSpace(v[i+4:]), `'"`)
	return v[:i] + "url=" + e.rewriteRef(ctx, b, base, target)
}

func (e *Engine) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return // the user went away
	}
	st := state(r.Context())
	if errors.Is(err, ErrBlockedAddress) || errors.Is(err, ErrBlockedPort) {
		e.opts.Logger.Warn("proxy blocked destination", "origin", st.origin.String(), "user", st.session.User.ID, "err", err)
		e.page(w, http.StatusForbidden, "Resource not available",
			"This resource cannot be reached through the library proxy.")
		return
	}
	e.opts.Logger.Warn("proxy upstream error", "origin", st.origin.String(), "err", err)
	e.page(w, http.StatusBadGateway, "Publisher unreachable",
		"The publisher's site did not respond. Please try again in a few minutes.")
}

// page writes a small self-contained error page.
func (e *Engine) page(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width, initial-scale=1"><title>%s</title>`+
		`<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5}</style>`+
		`</head><body><h1>%s</h1><p>%s</p></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(msg))
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
