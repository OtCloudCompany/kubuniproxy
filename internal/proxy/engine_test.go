package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
)

const proxyHost = "proxy.example.ac.ke"

type fixture struct {
	engine   *Engine
	sessions *session.Manager
	sess     *session.Session
	upstream *httptest.Server
	port     string // upstream port
	pdf      []byte
	lastReq  chan *http.Request
}

// newFixture starts a fake publisher on 127.0.0.1 reachable as pub.test,
// and an engine that whitelists pub.test and meta.test (which resolves to
// the cloud metadata address).
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{lastReq: make(chan *http.Request, 10)}
	f.pdf = make([]byte, 3<<20)
	_, _ = rand.Read(f.pdf)

	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		f.lastReq <- r.Clone(context.Background())
		_ = json.NewEncoder(w).Encode(r.Header)
	})
	mux.HandleFunc("/login-cookie", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "pubsess", Value: "secret-123", Path: "/"})
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		_, _ = io.WriteString(w, "welcome")
	})
	mux.HandleFunc("/redirect-abs", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://pub.test:"+f.port+"/target?a=1", http.StatusFound)
	})
	mux.HandleFunc("/redirect-rel", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/relative/path")
		w.WriteHeader(http.StatusMovedPermanently)
	})
	mux.HandleFunc("/redirect-away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/page", http.StatusFound)
	})
	mux.HandleFunc("/refresh", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Refresh", "0; url=/after")
	})
	mux.HandleFunc("/paper.pdf", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Length", strconv.Itoa(len(f.pdf)))
		_, _ = w.Write(f.pdf)
	})
	f.upstream = httptest.NewServer(mux)
	t.Cleanup(f.upstream.Close)
	u, _ := url.Parse(f.upstream.URL)
	f.port = u.Port()
	port, _ := strconv.Atoi(f.port)

	wl := NewWhitelist([]config.Resource{
		{Name: "Pub", URL: "http://pub.test/", Hosts: []string{"pub.test"}},
		{Name: "Meta", URL: "http://meta.test/", Hosts: []string{"meta.test"}},
	})
	mapper, err := hostmap.New(proxyHost, hostmap.NewMemoryAliases(), hostmap.WithSchemeFor(wl.SchemeFor))
	if err != nil {
		t.Fatal(err)
	}
	egress := NewEgress(EgressOptions{
		AllowedPorts: []int{port, 80},
		AllowNets:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		LookupNetIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "meta.test" {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	f.sessions = session.NewManager(session.Options{IdleTimeout: time.Hour, AbsoluteTimeout: 2 * time.Hour})
	f.sess = f.sessions.Create(auth.User{ID: "local:alice"}, "198.51.100.1")
	f.engine = NewEngine(Options{
		ProxyHost: proxyHost, Secure: true, Mapper: mapper, Whitelist: wl,
		Sessions: f.sessions, Egress: egress,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return f
}

// proxied returns the proxy URL for a path on the fake publisher.
func (f *fixture) proxied(t *testing.T, path string) *url.URL {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+proxyHost+"/login", nil)
	p, err := f.engine.ProxyURL(req, "http://pub.test:"+f.port+path)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(p)
	return u
}

func (f *fixture) do(t *testing.T, method string, u *url.URL, withSession bool, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, u.String(), nil)
	req.Host = u.Host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if withSession {
		req.AddCookie(&http.Cookie{Name: session.CookieName, Value: f.sess.ID})
	}
	rec := httptest.NewRecorder()
	f.engine.ServeHTTP(rec, req)
	return rec
}

func TestProxyURLAndAliasHost(t *testing.T) {
	f := newFixture(t)
	u := f.proxied(t, "/echo?q=1#frag")
	if !strings.HasPrefix(u.Host, hostmap.AliasPrefix) || !strings.HasSuffix(u.Host, "."+proxyHost) {
		t.Fatalf("proxy host = %q, want alias under %s (port %s)", u.Host, proxyHost, f.port)
	}
	if u.Scheme != "https" || u.RequestURI() != "/echo?q=1" || u.Fragment != "frag" {
		t.Fatalf("proxy URL = %s", u)
	}

	// Standard ports flatten to readable names.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+proxyHost+":8443/login", nil)
	req.Host = proxyHost + ":8443"
	p, err := f.engine.ProxyURL(req, "http://pub.test/x")
	if err != nil || p != "https://pub-test."+proxyHost+":8443/x" {
		t.Fatalf("ProxyURL = %q, %v", p, err)
	}
}

func TestOpenRelayRefused(t *testing.T) {
	f := newFixture(t)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+proxyHost+"/", nil)
	for _, target := range []string{
		"https://evil.example/", "http://127.0.0.1/", "javascript:alert(1)", "ftp://pub.test/",
		"https://" + proxyHost + "/admin", "not a url", "",
	} {
		if _, err := f.engine.ProxyURL(req, target); err == nil {
			t.Errorf("ProxyURL(%q) accepted a non-whitelisted target", target)
		}
	}
	tests := []struct {
		host   string
		status int
	}{
		{"evil-example." + proxyHost, http.StatusForbidden},
		{"127-0-0-1." + proxyHost, http.StatusForbidden},
		{"169-254-169-254." + proxyHost, http.StatusForbidden},
		{hostmap.AliasPrefix + "aaaaaaaaaaaaaaaa." + proxyHost, http.StatusNotFound},
		{"a---b." + proxyHost, http.StatusNotFound},
	}
	for _, tt := range tests {
		rec := f.do(t, http.MethodGet, &url.URL{Scheme: "https", Host: tt.host, Path: "/"}, true, nil)
		if rec.Code != tt.status {
			t.Errorf("%s: %d, want %d", tt.host, rec.Code, tt.status)
		}
	}
}

func TestSSRFThroughWhitelistedName(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, &url.URL{Scheme: "https", Host: "meta-test." + proxyHost, Path: "/latest/meta-data/"}, true, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cannot be reached") {
		t.Fatalf("metadata via whitelisted name: %d %s", rec.Code, rec.Body.String())
	}
}

func TestNoSessionRedirectsToLogin(t *testing.T) {
	f := newFixture(t)
	u := f.proxied(t, "/echo?x=1")
	rec := f.do(t, http.MethodGet, u, false, nil)
	want := "https://" + proxyHost + "/login?qurl=" + url.QueryEscape("http://pub.test:"+f.port+"/echo?x=1")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("no session: %d %q\nwant %q", rec.Code, rec.Header().Get("Location"), want)
	}
	if rec := f.do(t, http.MethodPost, u, false, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST without session: %d", rec.Code)
	}
	f.sessions.Destroy(f.sess.ID)
	if rec := f.do(t, http.MethodGet, u, true, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("ended session: %d", rec.Code)
	}
}

func TestCookiesStayOnServer(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, f.proxied(t, "/login-cookie"), true, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	for _, h := range []string{"Set-Cookie", "Strict-Transport-Security", "Content-Security-Policy"} {
		if v := rec.Header().Get(h); v != "" {
			t.Errorf("%s reached the browser: %q", h, v)
		}
	}

	rec = f.do(t, http.MethodGet, f.proxied(t, "/echo"), true, map[string]string{
		"Cookie":          "other=1",
		"X-Forwarded-For": "203.0.113.9",
		"Referer":         f.proxied(t, "/from-page").String(),
		"Origin":          "https://evil.example",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("echo status %d", rec.Code)
	}
	r := <-f.lastReq
	if got := r.Header.Get("Cookie"); got != "pubsess=secret-123" {
		t.Errorf("publisher got Cookie %q, want only its own cookie", got)
	}
	if strings.Contains(r.Header.Get("Cookie"), f.sess.ID) {
		t.Error("session id leaked to publisher")
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		t.Errorf("X-Forwarded-For leaked: %q", v)
	}
	if v := r.Header.Get("Referer"); v != "http://pub.test:"+f.port+"/from-page" {
		t.Errorf("Referer = %q, want it mapped back to the publisher", v)
	}
	if v := r.Header.Get("Origin"); v != "" {
		t.Errorf("foreign Origin forwarded: %q", v)
	}
	if r.Host != "pub.test:"+f.port {
		t.Errorf("Host = %q", r.Host)
	}

	// Another user's session does not see alice's publisher cookie.
	bob := f.sessions.Create(auth.User{ID: "local:bob"}, "")
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, f.proxied(t, "/echo").String(), nil)
	req.Host = f.proxied(t, "/echo").Host
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: bob.ID})
	f.engine.ServeHTTP(httptest.NewRecorder(), req)
	if got := (<-f.lastReq).Header.Get("Cookie"); got != "" {
		t.Errorf("bob's request carried %q", got)
	}
}

func TestRedirectRewriting(t *testing.T) {
	f := newFixture(t)
	abs := f.do(t, http.MethodGet, f.proxied(t, "/redirect-abs"), true, nil)
	if want := f.proxied(t, "/target?a=1").String(); abs.Header().Get("Location") != want {
		t.Errorf("absolute Location = %q, want %q", abs.Header().Get("Location"), want)
	}
	rel := f.do(t, http.MethodGet, f.proxied(t, "/redirect-rel"), true, nil)
	if want := f.proxied(t, "/relative/path").String(); rel.Header().Get("Location") != want {
		t.Errorf("relative Location = %q, want %q", rel.Header().Get("Location"), want)
	}
	away := f.do(t, http.MethodGet, f.proxied(t, "/redirect-away"), true, nil)
	if got := away.Header().Get("Location"); got != "https://elsewhere.example/page" {
		t.Errorf("off-site Location = %q, want unchanged", got)
	}
	ref := f.do(t, http.MethodGet, f.proxied(t, "/refresh"), true, nil)
	if want := "0; url=" + f.proxied(t, "/after").String(); ref.Header().Get("Refresh") != want {
		t.Errorf("Refresh = %q, want %q", ref.Header().Get("Refresh"), want)
	}
}

func TestPDFStreamsUntouched(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, f.proxied(t, "/paper.pdf"), true, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("pdf: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !bytes.Equal(rec.Body.Bytes(), f.pdf) {
		t.Fatalf("pdf body differs (%d bytes, want %d)", rec.Body.Len(), len(f.pdf))
	}
}

func TestUpstreamDown(t *testing.T) {
	f := newFixture(t)
	u := f.proxied(t, "/echo")
	f.upstream.Close()
	rec := f.do(t, http.MethodGet, u, true, nil)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "Publisher unreachable") {
		t.Fatalf("upstream down: %d", rec.Code)
	}
}
