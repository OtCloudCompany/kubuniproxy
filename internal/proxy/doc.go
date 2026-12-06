// Package proxy implements the proxy-by-hostname engine: mapping publisher
// hostnames to proxy hostnames, forwarding requests through a single egress
// interface, and refusing anything that is not whitelisted (SSRF protection).
package proxy
