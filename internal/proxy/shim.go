package proxy

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

//go:embed shim.js
var shimJS string

// shimConfig is what the browser shim needs to map URLs like the server.
type shimConfig struct {
	Suffix    string   `json:"s"`
	Scheme    string   `json:"b"`
	Port      string   `json:"p"`
	Hosts     []string `json:"h"`
	Domains   []string `json:"d"`
	HTTPHosts []string `json:"x"`
}

// ShimPath is where the proxy host serves the browser shim. Pages load it
// from there with a short <script src>, so the tag stays small (a
// <meta charset> must stay within the first 1024 bytes) and browsers cache
// one copy for every publisher.
const ShimPath = "/kpx/shim.js"

// shimTag returns the <script> element injected into proxied pages.
func (e *Engine) shimTag(b publicBase) string {
	return `<script src="` + b.url(e.opts.ProxyHost, ShimPath) + `"></script>`
}

// serveShim serves the shim with the configuration for this proxy.
func (e *Engine) serveShim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	hosts, domains, httpHosts := e.opts.Whitelist.Rules()
	b := e.publicBase(r)
	cfg, _ := json.Marshal(shimConfig{ // json.Marshal escapes <, > and &
		Suffix: e.opts.Mapper.Suffix(), Scheme: b.scheme, Port: b.port,
		Hosts: hosts, Domains: domains, HTTPHosts: httpHosts,
	})
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, strings.Replace(shimJS, "var C = __KPX_CONFIG__;", "var C = "+string(cfg)+";", 1))
}

// wantsShim reports whether a response is a page the browser will run as a
// document, rather than HTML fetched by a script (which must arrive as
// published).
func wantsShim(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "", "document", "iframe", "frame", "embed", "object":
		return true
	}
	return false
}

// botCheck reports whether a response is a bot-protection challenge
// (Cloudflare, AWS WAF). Their scripts look for modified browser functions,
// so these pages get no shim.
func botCheck(resp *http.Response) bool {
	return resp.Header.Get("Cf-Mitigated") != "" || resp.Header.Get("X-Amzn-Waf-Action") != ""
}
