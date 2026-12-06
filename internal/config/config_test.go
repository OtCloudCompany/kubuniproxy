package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimal = `
proxy:
  host: Proxy.Example.ac.ke.
listen:
  https: ""
resources:
  - name: arXiv
    url: https://arxiv.org/
    domains: [.arxiv.org]
`

func TestParseMinimalAppliesDefaults(t *testing.T) {
	cfg, err := Parse(strings.NewReader(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.Host != "proxy.example.ac.ke" {
		t.Errorf("Proxy.Host = %q, want normalised host", cfg.Proxy.Host)
	}
	if cfg.Listen.HTTP != ":80" || cfg.Listen.HTTPS != "" {
		t.Errorf("Listen = %+v", cfg.Listen)
	}
	if cfg.Session.IdleTimeout != 2*time.Hour || cfg.Session.AbsoluteTimeout != 12*time.Hour {
		t.Errorf("Session = %+v, want defaults", cfg.Session)
	}
	if got := cfg.Resources[0].Domains[0]; got != "arxiv.org" {
		t.Errorf("domain = %q, want leading dot removed", got)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "deploy", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Resources) != 5 {
		t.Errorf("example has %d resources, want the 5 Phase 0 sites", len(cfg.Resources))
	}
}

func TestParseRejectsUnknownKeys(t *testing.T) {
	_, err := Parse(strings.NewReader(minimal + "\nsesion:\n  idle_timeout: 1h\n"))
	if err == nil || !strings.Contains(err.Error(), "sesion") {
		t.Fatalf("err = %v, want unknown field error naming sesion", err)
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	in := `
proxy:
  host: "bad host"
listen:
  http: "80"
  https: ":443"
session:
  idle_timeout: 13h
  absolute_timeout: 12h
log:
  level: loud
resources:
  - name: A
    url: ftp://a.example.org/
    hosts: [a.example.org]
  - name: a
    url: https://b.example.org/
    domains: [org]
  - url: https://c.example.org/
    hosts: [c.example.org]
  - name: D
    url: https://d.example.org/
`
	_, err := Parse(strings.NewReader(in))
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v, want *ValidationError", err)
	}
	want := []string{
		`proxy.host "bad host"`,
		`listen.http "80"`,
		"tls.cert_file and tls.key_file are required",
		"idle_timeout (13h0m0s) must not exceed",
		`log.level "loud"`,
		`url "ftp://a.example.org/" must start with https://`,
		"(a): duplicate name",
		`domain "org" must be a hostname with at least two labels`,
		"resources[2]: name is required",
		"(D): at least one host or domain is required",
		`url host "d.example.org" is not covered`,
	}
	msg := err.Error()
	for _, w := range want {
		if !strings.Contains(msg, w) {
			t.Errorf("error does not mention %q\nfull error:\n%s", w, msg)
		}
	}
}

func TestValidateTLSPairing(t *testing.T) {
	in := minimal + "tls:\n  cert_file: /x.pem\n"
	_, err := Parse(strings.NewReader(in))
	if err == nil || !strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("err = %v, want TLS pairing error", err)
	}
}

func TestResourceAllows(t *testing.T) {
	r := Resource{Hosts: []string{"karuspace.karu.ac.ke"}, Domains: []string{"plos.org"}}
	tests := map[string]bool{
		"karuspace.karu.ac.ke":  true,
		"www.karu.ac.ke":        false,
		"plos.org":              true,
		"journals.plos.org":     true,
		"evilplos.org":          false,
		"plos.org.evil.example": false,
	}
	for host, want := range tests {
		if got := r.Allows(host); got != want {
			t.Errorf("Allows(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want not-exist", err)
	}
}

func TestParseEmptyFileFailsValidation(t *testing.T) {
	_, err := Parse(strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "proxy.host is required") {
		t.Fatalf("err = %v, want proxy.host required", err)
	}
}
