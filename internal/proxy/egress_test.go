package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
)

func TestAllowed(t *testing.T) {
	e := NewEgress(EgressOptions{})
	tests := map[string]bool{
		"8.8.8.8":          true,
		"41.89.10.5":       true, // a public Kenyan address
		"2606:4700::1111":  true,
		"127.0.0.1":        false,
		"127.8.9.10":       false,
		"10.1.2.3":         false,
		"172.16.0.1":       false,
		"172.31.255.255":   false,
		"192.168.1.1":      false,
		"169.254.169.254":  false, // cloud metadata
		"100.64.0.1":       false,
		"0.0.0.0":          false,
		"224.0.0.1":        false,
		"255.255.255.255":  false,
		"::1":              false,
		"::":               false,
		"fe80::1":          false,
		"fd00:ec2::254":    false, // AWS IPv6 metadata
		"::ffff:127.0.0.1": false, // IPv4-mapped loopback
		"::ffff:8.8.8.8":   true,
		"64:ff9b::a00:1":   false, // NAT64 of 10.0.0.1
		"2002:a00:1::":     false, // 6to4 of 10.0.0.1
	}
	for s, want := range tests {
		if got := e.Allowed(netip.MustParseAddr(s)); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", s, got, want)
		}
	}
	if e.Allowed(netip.Addr{}) {
		t.Error("zero address allowed")
	}
}

func TestAllowNetsExemption(t *testing.T) {
	e := NewEgress(EgressOptions{AllowNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}})
	if !e.Allowed(netip.MustParseAddr("10.20.1.1")) || e.Allowed(netip.MustParseAddr("10.21.1.1")) {
		t.Fatal("AllowNets not applied exactly")
	}
}

func get(t *testing.T, rt http.RoundTripper, rawURL string) error {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	resp, err := rt.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestDialRefusesBlockedDestinations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("blocked request reached the server")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	resolveTo := func(ip string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
	}
	e := NewEgress(EgressOptions{AllowedPorts: []int{port}, LookupNetIP: resolveTo("127.0.0.1")})

	// An IP literal and a DNS name that resolves to loopback are both refused.
	for _, target := range []string{srv.URL, "http://rebind.example:" + u.Port() + "/"} {
		if err := get(t, e.Transport(), target); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("%s: err = %v, want ErrBlockedAddress", target, err)
		}
	}
	// Metadata service by name.
	e = NewEgress(EgressOptions{AllowedPorts: []int{80}, LookupNetIP: resolveTo("169.254.169.254")})
	if err := get(t, e.Transport(), "http://metadata.example/latest/"); !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("metadata: err = %v", err)
	}
	// Ports outside the allowed set.
	e = NewEgress(EgressOptions{LookupNetIP: resolveTo("8.8.8.8")})
	if err := get(t, e.Transport(), "http://example.org:22/"); !errors.Is(err, ErrBlockedPort) {
		t.Errorf("port 22: err = %v", err)
	}
}

func TestDialSkipsBlockedAndUsesAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := NewEgress(EgressOptions{
		AllowedPorts: []int{port},
		AllowNets:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		LookupNetIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err := get(t, e.Transport(), "http://pub.example:"+u.Port()+"/"); err != nil {
		t.Fatalf("allowed address not used: %v", err)
	}
}
