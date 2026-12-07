package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is where the config file is read from when no path is given.
const DefaultPath = "/etc/kubuniproxy/config.yaml"

// Config is the native KubuniProxy configuration.
type Config struct {
	// Proxy is the proxy's own hostname, such as
	// "kubuniproxy.otcloud.co.ke". It serves login and admin pages, and
	// proxied hosts are mapped to labels directly under it.
	Proxy ProxyConfig `yaml:"proxy"`

	Listen    ListenConfig   `yaml:"listen"`
	TLS       TLSConfig      `yaml:"tls"`
	Database  DatabaseConfig `yaml:"database"`
	Session   SessionConfig  `yaml:"session"`
	Log       LogConfig      `yaml:"log"`
	Resources []Resource     `yaml:"resources"`
	// ResourceFiles are YAML files that each hold a list of resources, added
	// to Resources. Relative paths are relative to the config file. The
	// repository keeps the shared publisher list in deploy/resources.yaml.
	ResourceFiles []string       `yaml:"resource_files"`
	Branding      BrandingConfig `yaml:"branding"`
}

// ProxyConfig names the proxy host.
type ProxyConfig struct {
	Host string `yaml:"host"`
}

// ListenConfig sets the addresses the server listens on. An empty address
// disables that listener.
type ListenConfig struct {
	HTTP  string `yaml:"http"`
	HTTPS string `yaml:"https"`
}

// TLSConfig points at a certificate and key in PEM format. The certificate
// must cover the proxy host and its wildcard.
type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// DatabaseConfig locates the SQLite database file.
type DatabaseConfig struct {
	Path string `yaml:"path"`
}

// SessionConfig sets session lifetimes.
type SessionConfig struct {
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	AbsoluteTimeout time.Duration `yaml:"absolute_timeout"`
}

// LogConfig sets the log level: debug, info, warn or error.
type LogConfig struct {
	Level string `yaml:"level"`
}

// BrandingConfig holds institution-specific text for user-facing pages.
type BrandingConfig struct {
	InstitutionName string `yaml:"institution_name"`
}

// Resource is one whitelisted e-resource. Only hosts listed in Hosts, or
// under one of Domains, are proxied.
type Resource struct {
	Name string `yaml:"name"`
	// URL is the starting point users are sent to.
	URL string `yaml:"url"`
	// Hosts are exact hostnames that are proxied.
	Hosts []string `yaml:"hosts"`
	// Domains are parent domains: every host under them is proxied.
	Domains []string `yaml:"domains"`
}

// Defaults returns a config with every optional field set.
func Defaults() Config {
	return Config{
		Listen:   ListenConfig{HTTP: ":80", HTTPS: ":443"},
		Database: DatabaseConfig{Path: "/var/lib/kubuniproxy/kubuniproxy.db"},
		Session:  SessionConfig{IdleTimeout: 2 * time.Hour, AbsoluteTimeout: 12 * time.Hour},
		Log:      LogConfig{Level: "info"},
	}
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // the path comes from the operator
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := parse(f, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse reads a YAML config, fills in defaults and validates it. Unknown
// keys are errors, so typos are caught.
func Parse(r io.Reader) (*Config, error) { return parse(r, ".") }

func parse(r io.Reader, baseDir string) (*Config, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	cfg := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse: %w", err)
	}
	for _, rf := range cfg.ResourceFiles {
		if !filepath.IsAbs(rf) {
			rf = filepath.Join(baseDir, rf)
		}
		more, err := loadResources(rf)
		if err != nil {
			return nil, err
		}
		cfg.Resources = append(cfg.Resources, more...)
	}
	cfg.normalise()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalise() {
	c.Proxy.Host = normaliseHost(c.Proxy.Host)
	c.Log.Level = strings.ToLower(strings.TrimSpace(c.Log.Level))
	for i := range c.Resources {
		r := &c.Resources[i]
		r.Name = strings.TrimSpace(r.Name)
		for j := range r.Hosts {
			r.Hosts[j] = normaliseHost(r.Hosts[j])
		}
		for j := range r.Domains {
			r.Domains[j] = normaliseHost(strings.TrimPrefix(strings.TrimSpace(r.Domains[j]), "."))
		}
	}
}

func normaliseHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// ValidationError lists every problem found in a config.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid config:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// Validate checks the config and reports all problems at once.
func (c *Config) Validate() error {
	var p []string
	add := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }

	if c.Proxy.Host == "" {
		add("proxy.host is required")
	} else if !validHostname(c.Proxy.Host) {
		add("proxy.host %q is not a valid hostname", c.Proxy.Host)
	}

	if c.Listen.HTTP == "" && c.Listen.HTTPS == "" {
		add("listen: at least one of http or https must be set")
	}
	for name, addr := range map[string]string{"listen.http": c.Listen.HTTP, "listen.https": c.Listen.HTTPS} {
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			add("%s %q: %v", name, addr, err)
		}
	}

	switch {
	case c.Listen.HTTPS != "" && (c.TLS.CertFile == "" || c.TLS.KeyFile == ""):
		add("tls.cert_file and tls.key_file are required when listen.https is set")
	case (c.TLS.CertFile == "") != (c.TLS.KeyFile == ""):
		add("tls.cert_file and tls.key_file must be set together")
	}

	if c.Database.Path == "" {
		add("database.path is required")
	}

	if c.Session.IdleTimeout <= 0 {
		add("session.idle_timeout must be positive")
	}
	if c.Session.AbsoluteTimeout <= 0 {
		add("session.absolute_timeout must be positive")
	}
	if c.Session.IdleTimeout > c.Session.AbsoluteTimeout {
		add("session.idle_timeout (%s) must not exceed session.absolute_timeout (%s)",
			c.Session.IdleTimeout, c.Session.AbsoluteTimeout)
	}

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level %q must be debug, info, warn or error", c.Log.Level)
	}

	names := map[string]bool{}
	for i, r := range c.Resources {
		where := fmt.Sprintf("resources[%d]", i)
		if r.Name == "" {
			add("%s: name is required", where)
		} else {
			where = fmt.Sprintf("resources[%d] (%s)", i, r.Name)
			if names[strings.ToLower(r.Name)] {
				add("%s: duplicate name", where)
			}
			names[strings.ToLower(r.Name)] = true
		}
		u, err := url.Parse(r.URL)
		switch {
		case r.URL == "":
			add("%s: url is required", where)
		case err != nil:
			add("%s: url: %v", where, err)
		case u.Scheme != "https" && u.Scheme != "http":
			add("%s: url %q must start with https:// or http://", where, r.URL)
		case u.Hostname() == "":
			add("%s: url %q has no host", where, r.URL)
		}
		if len(r.Hosts) == 0 && len(r.Domains) == 0 {
			add("%s: at least one host or domain is required", where)
		}
		for _, h := range r.Hosts {
			if !validHostname(h) {
				add("%s: host %q is not a valid hostname", where, h)
			}
		}
		for _, d := range r.Domains {
			if !validHostname(d) || !strings.Contains(d, ".") {
				add("%s: domain %q must be a hostname with at least two labels", where, d)
			}
		}
		if err == nil && u.Hostname() != "" && !r.Allows(strings.ToLower(u.Hostname())) {
			add("%s: url host %q is not covered by its hosts or domains", where, u.Hostname())
		}
	}

	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

// Allows reports whether host (lowercase, without port) is proxied for r.
func (r Resource) Allows(host string) bool {
	for _, h := range r.Hosts {
		if host == h {
			return true
		}
	}
	for _, d := range r.Domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// validHostname checks for letters, digits, hyphens and underscores in
// dot-separated labels of 1 to 63 characters.
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// loadResources reads a YAML list of resources.
func loadResources(path string) ([]Resource, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path comes from the operator's config
	if err != nil {
		return nil, fmt.Errorf("resource_files: %w", err)
	}
	var rs []Resource
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&rs); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("resource_files: %s: %w", path, err)
	}
	return rs, nil
}
