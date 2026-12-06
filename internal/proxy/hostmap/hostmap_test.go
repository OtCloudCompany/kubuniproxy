package hostmap

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const suffix = "kubuniproxy.example.ac.ke"

func newMapper(t *testing.T, opts ...Option) *Mapper {
	t.Helper()
	m, err := New(suffix, NewMemoryAliases(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFlattenedHosts(t *testing.T) {
	tests := []struct {
		name   string
		origin Origin
		want   string // proxy host
		decode Origin // expected Origin() result
	}{
		{
			name:   "simple",
			origin: Origin{Scheme: "https", Host: "www.jstor.org"},
			want:   "www-jstor-org." + suffix,
			decode: Origin{Scheme: "https", Host: "www.jstor.org"},
		},
		{
			name:   "hyphen doubled",
			origin: Origin{Scheme: "https", Host: "link-springer.example.com"},
			want:   "link--springer-example-com." + suffix,
			decode: Origin{Scheme: "https", Host: "link-springer.example.com"},
		},
		{
			name:   "uppercase and trailing dot",
			origin: Origin{Scheme: "HTTPS", Host: "OnlineLibrary.Wiley.COM."},
			want:   "onlinelibrary-wiley-com." + suffix,
			decode: Origin{Scheme: "https", Host: "onlinelibrary.wiley.com"},
		},
		{
			name:   "default port dropped",
			origin: Origin{Scheme: "https", Host: "arxiv.org", Port: 443},
			want:   "arxiv-org." + suffix,
			decode: Origin{Scheme: "https", Host: "arxiv.org"},
		},
		{
			name:   "IDN to punycode",
			origin: Origin{Scheme: "https", Host: "bücher.example"},
			want:   "xn----bcher--kva-example." + suffix,
			decode: Origin{Scheme: "https", Host: "xn--bcher-kva.example"},
		},
		{
			name:   "IPv4 literal",
			origin: Origin{Scheme: "https", Host: "192.0.2.10"},
			want:   "192-0-2-10." + suffix,
			decode: Origin{Scheme: "https", Host: "192.0.2.10"},
		},
		{
			name:   "label of exactly 63 characters",
			origin: Origin{Scheme: "https", Host: strings.Repeat("a", 30) + "." + strings.Repeat("b", 32)},
			want:   strings.Repeat("a", 30) + "-" + strings.Repeat("b", 32) + "." + suffix,
			decode: Origin{Scheme: "https", Host: strings.Repeat("a", 30) + "." + strings.Repeat("b", 32)},
		},
	}
	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMapper(t)
			got, err := m.ProxyHost(ctx, tt.origin)
			if err != nil {
				t.Fatalf("ProxyHost: %v", err)
			}
			if got != tt.want {
				t.Fatalf("ProxyHost = %q, want %q", got, tt.want)
			}
			back, err := m.Origin(ctx, got)
			if err != nil {
				t.Fatalf("Origin(%q): %v", got, err)
			}
			if back != tt.decode {
				t.Fatalf("Origin(%q) = %+v, want %+v", got, back, tt.decode)
			}
		})
	}
}

func TestAliasedOrigins(t *testing.T) {
	long := strings.Repeat("a", 40) + "." + strings.Repeat("b", 30) + ".com"
	tests := []struct {
		name   string
		origin Origin
		want   Origin
	}{
		{"long name", Origin{Scheme: "https", Host: long}, Origin{Scheme: "https", Host: long}},
		{"non-default port", Origin{Scheme: "https", Host: "journals.example.org", Port: 8443}, Origin{Scheme: "https", Host: "journals.example.org", Port: 8443}},
		{"http where default is https", Origin{Scheme: "http", Host: "old.example.org"}, Origin{Scheme: "http", Host: "old.example.org"}},
		{"http default port dropped", Origin{Scheme: "http", Host: "old.example.org", Port: 80}, Origin{Scheme: "http", Host: "old.example.org"}},
		{"underscore", Origin{Scheme: "https", Host: "my_host.example.org"}, Origin{Scheme: "https", Host: "my_host.example.org"}},
	}
	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMapper(t)
			got, err := m.ProxyHost(ctx, tt.origin)
			if err != nil {
				t.Fatalf("ProxyHost: %v", err)
			}
			label := strings.TrimSuffix(got, "."+suffix)
			if !strings.HasPrefix(label, AliasPrefix) || len(label) != len(AliasPrefix)+aliasHashLen {
				t.Fatalf("ProxyHost = %q, want an alias label", got)
			}
			again, err := m.ProxyHost(ctx, tt.origin)
			if err != nil || again != got {
				t.Fatalf("second ProxyHost = %q, %v; want %q (stable alias)", again, err, got)
			}
			back, err := m.Origin(ctx, got)
			if err != nil {
				t.Fatalf("Origin(%q): %v", got, err)
			}
			if back != tt.want {
				t.Fatalf("Origin = %+v, want %+v", back, tt.want)
			}
		})
	}
}

func TestSchemeFor(t *testing.T) {
	httpOnly := func(h string) string {
		if h == "old.example.org" {
			return "http"
		}
		return "https"
	}
	m := newMapper(t, WithSchemeFor(httpOnly))
	ctx := context.Background()

	got, err := m.ProxyHost(ctx, Origin{Scheme: "http", Host: "old.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "old-example-org."+suffix {
		t.Fatalf("ProxyHost = %q, want flattened label for configured http host", got)
	}
	back, err := m.Origin(ctx, got)
	if err != nil || back.Scheme != "http" {
		t.Fatalf("Origin = %+v, %v; want scheme http", back, err)
	}

	// https for an http-configured host must not decode as http.
	got, err = m.ProxyHost(ctx, Origin{Scheme: "https", Host: "old.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, AliasPrefix) {
		t.Fatalf("ProxyHost = %q, want alias", got)
	}
}

func TestOriginRejects(t *testing.T) {
	m := newMapper(t)
	ctx := context.Background()
	tests := []struct {
		host string
		want error
	}{
		{"www-jstor-org.other.example", ErrNotProxyHost},
		{suffix, ErrNotProxyHost},
		{"a.b." + suffix, ErrNotProxyHost},
		{"evil" + suffix, ErrNotProxyHost},
		{"a---b." + suffix, ErrInvalidHost},
		{"-arxiv-org." + suffix, ErrInvalidHost},
		{"arxiv-org-." + suffix, ErrInvalidHost},
		{"arxiv_org." + suffix, ErrInvalidHost},
		{AliasPrefix + "aaaaaaaaaaaaaaaa." + suffix, ErrUnknownAlias},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			_, err := m.Origin(ctx, tt.host)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Origin(%q) error = %v, want %v", tt.host, err, tt.want)
			}
		})
	}
}

func TestOriginAcceptsPortAndCase(t *testing.T) {
	m := newMapper(t)
	o, err := m.Origin(context.Background(), "WWW-JSTOR-ORG.KubuniProxy.Example.ac.ke:443")
	if err != nil {
		t.Fatal(err)
	}
	if o.Host != "www.jstor.org" {
		t.Fatalf("Host = %q, want www.jstor.org", o.Host)
	}
}

func TestProxyHostRejects(t *testing.T) {
	m := newMapper(t)
	ctx := context.Background()
	tests := []struct {
		name   string
		origin Origin
		want   error
	}{
		{"empty host", Origin{Scheme: "https"}, ErrInvalidHost},
		{"ftp", Origin{Scheme: "ftp", Host: "example.org"}, ErrInvalidScheme},
		{"host with port", Origin{Scheme: "https", Host: "example.org:8443"}, ErrInvalidHost},
		{"ipv6", Origin{Scheme: "https", Host: "[::1]"}, ErrInvalidHost},
		{"empty label", Origin{Scheme: "https", Host: "a..b"}, ErrInvalidHost},
		{"bad port", Origin{Scheme: "https", Host: "a.b", Port: 70000}, ErrInvalidHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := m.ProxyHost(ctx, tt.origin)
			if !errors.Is(err, tt.want) {
				t.Fatalf("ProxyHost(%+v) error = %v, want %v", tt.origin, err, tt.want)
			}
		})
	}
}

func TestNewRejectsBadSuffix(t *testing.T) {
	if _, err := New("bad suffix", NewMemoryAliases()); err == nil {
		t.Fatal("New accepted an invalid suffix")
	}
	if _, err := New(suffix, nil); err == nil {
		t.Fatal("New accepted a nil store")
	}
}

func TestOriginString(t *testing.T) {
	if got := (Origin{Scheme: "https", Host: "a.org", Port: 8443}).String(); got != "https://a.org:8443" {
		t.Fatalf("String() = %q", got)
	}
}

// FuzzRoundTrip checks that every host the mapper accepts decodes back to
// the same origin, and that a decoded label always re-encodes to itself.
func FuzzRoundTrip(f *testing.F) {
	for _, s := range []string{
		"www.jstor.org", "link-springer.example.com", "a--b.c", "xn--bcher-kva.example",
		"bücher.example", "UPPER.Example.ORG", strings.Repeat("x", 70) + ".org", "my_host.org", "1.2.3.4",
	} {
		f.Add(s, uint16(0), false)
	}
	f.Fuzz(func(t *testing.T, host string, port uint16, useHTTP bool) {
		m, err := New(suffix, NewMemoryAliases())
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		scheme := "https"
		if useHTTP {
			scheme = "http"
		}
		in := Origin{Scheme: scheme, Host: host, Port: int(port)}
		ph, err := m.ProxyHost(ctx, in)
		if err != nil {
			return // rejected input is fine
		}
		want, err := normalizeOrigin(in)
		if err != nil {
			t.Fatalf("ProxyHost accepted %+v that normalizeOrigin rejects: %v", in, err)
		}
		got, err := m.Origin(ctx, ph)
		if err != nil {
			t.Fatalf("Origin(%q) for %+v: %v", ph, in, err)
		}
		if got != want {
			t.Fatalf("round trip %+v -> %q -> %+v, want %+v", in, ph, got, want)
		}
		label := strings.TrimSuffix(ph, "."+suffix)
		if len(label) > maxLabel {
			t.Fatalf("label %q longer than %d", label, maxLabel)
		}
	})
}

func FuzzUnflatten(f *testing.F) {
	for _, s := range []string{"www-jstor-org", "a--b-c", "a---b", "-a", "a-", "xn----bcher--kva-example", "a----b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, label string) {
		host, err := Unflatten(label)
		if err != nil {
			return
		}
		back, ok := Flatten(host)
		if !ok || back != label {
			t.Fatalf("Unflatten(%q) = %q, but Flatten gives %q, %v", label, host, back, ok)
		}
	})
}
