package proxy

import (
	"net/url"
	"strings"

	"github.com/OtCloudCompany/kubuniproxy/internal/config"
)

// Whitelist decides which publisher hosts may be proxied. Only hosts listed
// in a resource, or under one of its domains, are allowed: the proxy is
// never an open relay.
type Whitelist struct {
	resources []config.Resource
	// schemes maps a resource's start URL host to its scheme, so http-only
	// publishers keep plain hostnames.
	schemes map[string]string
}

// NewWhitelist builds a whitelist from configured resources.
func NewWhitelist(resources []config.Resource) *Whitelist {
	w := &Whitelist{resources: resources, schemes: map[string]string{}}
	for _, r := range resources {
		if u, err := url.Parse(r.URL); err == nil && u.Scheme == "http" {
			w.schemes[strings.ToLower(u.Hostname())] = "http"
		}
	}
	return w
}

// Allows reports whether host (any case, no port) may be proxied.
func (w *Whitelist) Allows(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, r := range w.resources {
		if r.Allows(host) {
			return true
		}
	}
	return false
}

// SchemeFor returns the default scheme for a host: http when a resource's
// start URL uses http on that host, otherwise https.
func (w *Whitelist) SchemeFor(host string) string {
	if s, ok := w.schemes[host]; ok {
		return s
	}
	return "https"
}
