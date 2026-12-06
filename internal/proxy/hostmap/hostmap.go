// Package hostmap maps publisher origins to proxy hostnames and back.
//
// A publisher host is flattened into a single DNS label under the proxy's
// parent domain, so one wildcard certificate covers every proxied host
// (see docs/decisions/0005-hostname-mapping.md):
//
//	www.jstor.org             -> www-jstor-org.<suffix>
//	link-springer.example.com -> link--springer-example-com.<suffix>
//
// Each "-" becomes "--" and each "." becomes "-". Hosts that cannot be
// flattened into a valid label of at most 63 characters, origins with a
// non-default port, and origins whose scheme differs from the default for
// their host get an alias label instead. An alias starts with "kpx---".
// In a flattened label every run of hyphens has length 1 (a dot) or an even
// length (hyphens), because a valid hostname never has a hyphen next to a
// dot; a run of three therefore marks an alias and cannot collide.
package hostmap

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/idna"
)

const (
	// maxLabel is the longest DNS label allowed (RFC 1035).
	maxLabel = 63
	// AliasPrefix starts every alias label.
	AliasPrefix = "kpx---"
	// aliasHashLen is the number of base32 characters of hash in an alias.
	aliasHashLen = 16
)

// Errors returned by the mapper.
var (
	ErrInvalidHost    = errors.New("hostmap: invalid host")
	ErrNotProxyHost   = errors.New("hostmap: not a host under the proxy domain")
	ErrUnknownAlias   = errors.New("hostmap: unknown alias")
	ErrInvalidScheme  = errors.New("hostmap: scheme must be http or https")
	ErrAliasCollision = errors.New("hostmap: alias collision")
)

// Origin is a publisher origin: a scheme and a host with an optional port.
type Origin struct {
	Scheme string // "https" or "http"
	Host   string // lowercase ASCII hostname, without port
	Port   int    // 0 means the default port for Scheme
}

// String returns the origin as a URL prefix, such as "https://www.jstor.org".
func (o Origin) String() string {
	if o.Port == 0 {
		return o.Scheme + "://" + o.Host
	}
	return o.Scheme + "://" + net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
}

// AliasStore persists alias labels so they can be decoded later.
type AliasStore interface {
	// LookupAlias returns the origin stored for label, or ok == false.
	LookupAlias(ctx context.Context, label string) (o Origin, ok bool, err error)
	// SaveAlias stores origin under label. Saving the same pair twice is
	// not an error.
	SaveAlias(ctx context.Context, label string, o Origin) error
}

// Mapper converts between publisher origins and proxy hostnames.
type Mapper struct {
	suffix  string
	aliases AliasStore
	// schemeFor returns the scheme used for a flattened (non-alias) host.
	schemeFor func(host string) string
}

// Option configures a Mapper.
type Option func(*Mapper)

// WithSchemeFor sets the function that gives the default scheme of a host,
// usually from the resource configuration. Without it every host defaults
// to https.
func WithSchemeFor(f func(host string) string) Option {
	return func(m *Mapper) { m.schemeFor = f }
}

// New returns a Mapper for proxy hostnames under suffix, such as
// "kubuniproxy.otcloud.co.ke". Aliases are kept in store.
func New(suffix string, store AliasStore, opts ...Option) (*Mapper, error) {
	s, err := normalizeHost(strings.TrimSuffix(suffix, "."))
	if err != nil {
		return nil, fmt.Errorf("proxy suffix %q: %w", suffix, err)
	}
	if store == nil {
		return nil, errors.New("hostmap: nil alias store")
	}
	m := &Mapper{suffix: s, aliases: store, schemeFor: func(string) string { return "https" }}
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

// Suffix returns the proxy parent domain.
func (m *Mapper) Suffix() string { return m.suffix }

// ProxyHost returns the proxy hostname for origin o, creating and saving an
// alias when the origin cannot be flattened.
func (m *Mapper) ProxyHost(ctx context.Context, o Origin) (string, error) {
	o, err := normalizeOrigin(o)
	if err != nil {
		return "", err
	}
	label, ok := Flatten(o.Host)
	if ok && o.Port == 0 && o.Scheme == m.schemeFor(o.Host) {
		return label + "." + m.suffix, nil
	}

	label = aliasLabel(o)
	existing, found, err := m.aliases.LookupAlias(ctx, label)
	if err != nil {
		return "", err
	}
	if found {
		if existing != o {
			return "", fmt.Errorf("%w: %s used by %s and %s", ErrAliasCollision, label, existing, o)
		}
	} else if err := m.aliases.SaveAlias(ctx, label, o); err != nil {
		return "", err
	}
	return label + "." + m.suffix, nil
}

// Origin returns the publisher origin for a proxy hostname. proxyHost may
// carry a port, which is ignored.
func (m *Mapper) Origin(ctx context.Context, proxyHost string) (Origin, error) {
	h := strings.ToLower(strings.TrimSuffix(stripPort(proxyHost), "."))
	label, ok := strings.CutSuffix(h, "."+m.suffix)
	if !ok || label == "" || strings.Contains(label, ".") {
		return Origin{}, fmt.Errorf("%w: %q", ErrNotProxyHost, proxyHost)
	}

	if strings.HasPrefix(label, AliasPrefix) {
		o, found, err := m.aliases.LookupAlias(ctx, label)
		if err != nil {
			return Origin{}, err
		}
		if !found {
			return Origin{}, fmt.Errorf("%w: %q", ErrUnknownAlias, label)
		}
		return o, nil
	}

	host, err := Unflatten(label)
	if err != nil {
		return Origin{}, err
	}
	return Origin{Scheme: m.schemeFor(host), Host: host}, nil
}

// Flatten encodes a normalised hostname as a single label. It reports false
// when the host is not a valid LDH hostname or the label would be longer
// than 63 characters; such hosts need an alias.
func Flatten(host string) (string, bool) {
	if !validLDH(host) {
		return "", false
	}
	label := strings.ReplaceAll(host, "-", "--")
	label = strings.ReplaceAll(label, ".", "-")
	if len(label) > maxLabel {
		return "", false
	}
	return label, true
}

// Unflatten decodes a label produced by Flatten. It rejects labels that
// Flatten would never produce, so every accepted label has exactly one
// hostname.
func Unflatten(label string) (string, error) {
	if label == "" || len(label) > maxLabel {
		return "", fmt.Errorf("%w: label %q", ErrInvalidHost, label)
	}
	var b strings.Builder
	b.Grow(len(label))
	for i := 0; i < len(label); i++ {
		c := label[i]
		if c != '-' {
			b.WriteByte(c)
			continue
		}
		if i+1 < len(label) && label[i+1] == '-' {
			b.WriteByte('-')
			i++
			continue
		}
		b.WriteByte('.')
	}
	host := b.String()
	if back, ok := Flatten(host); !ok || back != label {
		return "", fmt.Errorf("%w: label %q", ErrInvalidHost, label)
	}
	return host, nil
}

// normalizeOrigin lowercases the scheme, converts the host to ASCII and
// drops a port that is the default for the scheme.
func normalizeOrigin(o Origin) (Origin, error) {
	o.Scheme = strings.ToLower(o.Scheme)
	if o.Scheme != "https" && o.Scheme != "http" {
		return Origin{}, fmt.Errorf("%w: %q", ErrInvalidScheme, o.Scheme)
	}
	host, err := normalizeHost(o.Host)
	if err != nil {
		return Origin{}, err
	}
	o.Host = host
	if o.Port < 0 || o.Port > 65535 {
		return Origin{}, fmt.Errorf("%w: port %d", ErrInvalidHost, o.Port)
	}
	if (o.Scheme == "https" && o.Port == 443) || (o.Scheme == "http" && o.Port == 80) {
		o.Port = 0
	}
	return o, nil
}

var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(false), // allow underscores; they are aliased
	idna.BidiRule(),
)

// normalizeHost returns the lowercase ASCII (punycode) form of host.
func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.ContainsAny(host, ":/?#[]@ ") {
		return "", fmt.Errorf("%w: %q", ErrInvalidHost, host)
	}
	ascii, err := idnaProfile.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %w", ErrInvalidHost, host, err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", fmt.Errorf("%w: %q is too long", ErrInvalidHost, host)
	}
	for _, l := range strings.Split(ascii, ".") {
		if l == "" || len(l) > maxLabel {
			return "", fmt.Errorf("%w: %q", ErrInvalidHost, host)
		}
	}
	return ascii, nil
}

// validLDH reports whether host consists of labels of letters, digits and
// hyphens that do not start or end with a hyphen.
func validLDH(host string) bool {
	if host == "" {
		return false
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > maxLabel || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			isLetter := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLetter && !isDigit && c != '-' {
				return false
			}
		}
	}
	return true
}

var aliasEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// aliasLabel returns the deterministic alias label for a normalised origin.
func aliasLabel(o Origin) string {
	sum := sha256.Sum256([]byte(o.String()))
	return AliasPrefix + strings.ToLower(aliasEncoding.EncodeToString(sum[:]))[:aliasHashLen]
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// MemoryAliases is an in-memory AliasStore, safe for concurrent use. It is
// used in tests and until the database store is available.
type MemoryAliases struct {
	mu sync.RWMutex
	m  map[string]Origin
}

// NewMemoryAliases returns an empty in-memory alias store.
func NewMemoryAliases() *MemoryAliases {
	return &MemoryAliases{m: make(map[string]Origin)}
}

// LookupAlias implements AliasStore.
func (s *MemoryAliases) LookupAlias(_ context.Context, label string) (Origin, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.m[label]
	return o, ok, nil
}

// SaveAlias implements AliasStore.
func (s *MemoryAliases) SaveAlias(_ context.Context, label string, o Origin) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.m[label]; ok && existing != o {
		return fmt.Errorf("%w: %s", ErrAliasCollision, label)
	}
	s.m[label] = o
	return nil
}
