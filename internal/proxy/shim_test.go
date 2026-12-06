package proxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
)

func TestShimServed(t *testing.T) {
	f := newFixture(t)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+proxyHost+ShimPath, nil)
	rec := httptest.NewRecorder()
	f.engine.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("shim: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(body, "__KPX_CONFIG__") ||
		!strings.Contains(body, `{"s":"`+proxyHost+`","b":"https","p":"","h":["pub.test","meta.test"],"d":[],"x":["meta.test","pub.test"]}`) {
		t.Errorf("shim config not filled in:\n%.400s", body)
	}
}

func TestShimInjectedIntoDocumentsOnly(t *testing.T) {
	f := newFixture(t)
	f.upstream.Config.Handler.(*http.ServeMux).HandleFunc("/doc", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><meta charset="windows-1252"><title>t</title></head><body>x</body></html>`)
	})
	tag := `<script src="https://` + proxyHost + ShimPath + `"></script>`
	doc := f.do(t, http.MethodGet, f.proxied(t, "/doc"), true, map[string]string{"Sec-Fetch-Dest": "document"})
	if want := "<head>" + tag + `<meta charset="windows-1252">`; !strings.Contains(doc.Body.String(), want) {
		t.Errorf("document: want %q in\n%s", want, doc.Body.String())
	}
	frag := f.do(t, http.MethodGet, f.proxied(t, "/doc"), true, map[string]string{"Sec-Fetch-Dest": "empty"})
	if strings.Contains(frag.Body.String(), ShimPath) {
		t.Errorf("fetched HTML got the shim:\n%s", frag.Body.String())
	}
}

// dspacePage is a cut-down DSpace 7 page: its script builds REST URLs from
// a bare hostname in the server-rendered state, which server-side
// rewriting cannot see.
const dspacePage = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>loading</title>
<script id="state" type="application/json">{"rest":{"ssl":true,"host":"repo.test","port":443,"nameSpace":"/server"}}</script>
</head><body><ds-app></ds-app><script>
var st = JSON.parse(document.getElementById("state").textContent).rest;
var base = (st.ssl ? "https://" : "http://") + st.host + st.nameSpace;
var out = {};
function finish() {
  var a = document.createElement("a"); a.setAttribute("href", "https://" + st.host + "/items/1"); out.anchor = a.href;
  var img = document.createElement("img"); img.src = "https://" + st.host + "/logo.png"; out.img = img.src;
  out.other = window.__kpxMap ? window.__kpxMap("https://elsewhere.example/x") : "no shim";
  out.alias = window.__kpxMap ? window.__kpxMap("https://" + st.host + ":8443/x") : "no shim";
  var sw = navigator.serviceWorker ? navigator.serviceWorker.register("/sw.js").then(function () { return "registered"; }, function () { return "blocked"; }) : Promise.resolve("none");
  sw.then(function (v) { out.serviceWorker = v; document.title = "done:" + JSON.stringify(out); });
}
fetch(base + "/api/core/items").then(function (r) { return r.json(); }).then(function (j) {
  out.fetch = j.ok;
  return fetch(j._links.next.href);
}).then(function (r) { return r.json(); }).then(function (j) {
  out.chained = j.ok;
  var x = new XMLHttpRequest();
  x.open("GET", base + "/api/core/items");
  x.onload = function () { out.xhr = JSON.parse(x.responseText).ok; finish(); };
  x.onerror = function () { out.xhr = "error"; finish(); };
  x.send();
}).catch(function (e) { out.err = String(e); finish(); });
</script></body></html>`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestShimInBrowser loads a DSpace-like page through the proxy in headless
// Chromium (Playwright) and checks the page's own requests stay on the
// proxy. It runs only with KPX_E2E=1 and node with Playwright installed.
func TestShimInBrowser(t *testing.T) {
	if os.Getenv("KPX_E2E") == "" {
		t.Skip("set KPX_E2E=1 to run the browser test (needs node and Playwright)")
	}
	seen := make(chan string, 20)
	pub := http.NewServeMux()
	pub.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r) // logo, favicon
			return
		}
		seen <- r.Host + r.URL.RequestURI()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, dspacePage)
	})
	pub.HandleFunc("/server/api/core/items", func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Host + r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/hal+json;charset=UTF-8")
		_, _ = io.WriteString(w, `{"ok":true,"_links":{"next":{"href":"https://repo.test/server/api/core/items?page=2"}}}`)
	})
	upstream := httptest.NewServer(pub)
	t.Cleanup(upstream.Close)

	const host = "kubuni.localhost"
	wl := NewWhitelist([]config.Resource{{Name: "Repo", URL: "https://repo.test/", Hosts: []string{"repo.test"}}})
	mapper, err := hostmap.New(host, hostmap.NewMemoryAliases(), hostmap.WithSchemeFor(wl.SchemeFor))
	if err != nil {
		t.Fatal(err)
	}
	sessions := session.NewManager(session.Options{IdleTimeout: time.Hour, AbsoluteTimeout: 2 * time.Hour})
	sess := sessions.Create(auth.User{ID: "local:e2e"}, "127.0.0.1")
	engine := NewEngine(Options{
		ProxyHost: host, Mapper: mapper, Whitelist: wl, Sessions: sessions, Egress: NewEgress(EgressOptions{}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	// Send https://repo.test to the plain-HTTP test publisher.
	target := strings.TrimPrefix(upstream.URL, "http://")
	engine.rp.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme, r.URL.Host = "http", target
		return http.DefaultTransport.RoundTrip(r)
	})

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: engine, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	start := "http://repo-test." + host + ":" + strconv.Itoa(port) + "/"
	cmd := exec.CommandContext(ctx, "node", "../../testing/e2e/shim.cjs", start, "."+host, sess.ID)
	cmd.Stderr = os.Stderr
	outBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("browser run failed: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(outBytes, &got); err != nil {
		t.Fatalf("browser output %q: %v", outBytes, err)
	}
	base := "http://repo-test." + host + ":" + strconv.Itoa(port)
	want := map[string]any{
		"fetch": true, "chained": true, "xhr": true,
		"anchor":        base + "/items/1",
		"img":           base + "/logo.png",
		"other":         "https://elsewhere.example/x",
		"alias":         "http://" + host + ":" + strconv.Itoa(port) + "/login?qurl=https%3A%2F%2Frepo.test%3A8443%2Fx",
		"serviceWorker": "blocked",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	if errs, _ := got["pageErrors"].([]any); len(errs) > 0 || got["err"] != nil {
		t.Errorf("page errors: %v %v", errs, got["err"])
	}
	close(seen)
	var paths []string
	for p := range seen {
		paths = append(paths, p)
	}
	if len(paths) != 4 { // page, items, items?page=2, items again by XHR
		t.Errorf("publisher saw %d requests, want 4: %v", len(paths), paths)
	}
}

func TestNoShimOnBotChallenge(t *testing.T) {
	f := newFixture(t)
	f.upstream.Config.Handler.(*http.ServeMux).HandleFunc("/challenge", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<html><head><title>Just a moment</title></head><body></body></html>`)
	})
	rec := f.do(t, http.MethodGet, f.proxied(t, "/challenge"), true, map[string]string{"Sec-Fetch-Dest": "document"})
	if strings.Contains(rec.Body.String(), ShimPath) {
		t.Errorf("challenge page got the shim:\n%s", rec.Body.String())
	}
}

func TestJarCookieWinsOverBrowserCookie(t *testing.T) {
	f := newFixture(t)
	f.do(t, http.MethodGet, f.proxied(t, "/login-cookie"), true, nil) // jar: pubsess=secret-123
	f.do(t, http.MethodGet, f.proxied(t, "/echo"), true, map[string]string{"Cookie": "pubsess=forged; aws-waf-token=tok"})
	if got := (<-f.lastReq).Header.Get("Cookie"); got != "pubsess=secret-123; aws-waf-token=tok" {
		t.Errorf("Cookie = %q", got)
	}
}
