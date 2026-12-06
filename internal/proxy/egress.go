package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// ErrBlockedAddress is returned when a publisher host resolves only to
// addresses the proxy must never connect to.
var ErrBlockedAddress = errors.New("proxy: destination address is not allowed")

// ErrBlockedPort is returned for destination ports outside the allowed set.
var ErrBlockedPort = errors.New("proxy: destination port is not allowed")

// blockedNets are never dialled: loopback, private, link-local (including
// cloud metadata at 169.254.169.254), carrier-grade NAT, multicast,
// reserved and documentation ranges, and IPv6 transition ranges that can
// embed an IPv4 address.
var blockedNets = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// EgressOptions configure an Egress. Zero values are safe defaults.
type EgressOptions struct {
	// AllowedPorts are the destination ports that may be dialled.
	// Default: 80 and 443.
	AllowedPorts []int
	// AllowNets exempts prefixes from the block list. Only tests and
	// deliberate on-campus setups should set it.
	AllowNets []netip.Prefix
	// LookupNetIP resolves hostnames. Default: net.DefaultResolver.
	LookupNetIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Egress is the single path for outbound requests to publishers (brief
// section 3.4). It resolves names itself and refuses blocked addresses
// before connecting, and again in the dialer's Control hook, so DNS
// rebinding between the check and the connect cannot bypass it.
type Egress struct {
	opts      EgressOptions
	ports     map[int]bool
	transport *http.Transport
}

// NewEgress returns an egress using the host network.
func NewEgress(opts EgressOptions) *Egress {
	if len(opts.AllowedPorts) == 0 {
		opts.AllowedPorts = []int{80, 443}
	}
	if opts.LookupNetIP == nil {
		opts.LookupNetIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	e := &Egress{opts: opts, ports: map[int]bool{}}
	for _, p := range opts.AllowedPorts {
		e.ports[p] = true
	}
	e.transport = &http.Transport{
		Proxy:                 nil, // never route through an environment proxy
		DialContext:           e.dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return e
}

// Transport returns the RoundTripper for publisher requests.
func (e *Egress) Transport() http.RoundTripper { return e.transport }

// Allowed reports whether addr may be dialled.
func (e *Egress) Allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range e.opts.AllowNets {
		if p.Contains(addr) {
			return true
		}
	}
	if !addr.IsValid() {
		return false
	}
	for _, p := range blockedNets {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func (e *Egress) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !e.ports[port] {
		return nil, fmt.Errorf("%w: %s", ErrBlockedPort, portStr)
	}

	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		addrs, err = e.opts.LookupNetIP(ctx, host)
		if err != nil {
			return nil, err
		}
	}

	d := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !e.Allowed(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
			}
			return nil
		},
	}
	lastErr := fmt.Errorf("%w: %s", ErrBlockedAddress, host)
	for _, a := range addrs {
		if !e.Allowed(a) {
			continue
		}
		conn, err := d.DialContext(ctx, network, netip.AddrPortFrom(a.Unmap(), uint16(port)).String()) //nolint:gosec // port is from the allowed set
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
