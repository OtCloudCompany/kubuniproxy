package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type result struct {
	code           int
	stdout, stderr string
}

func runWith(t *testing.T, ctx context.Context, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(ctx, args, streams{in: strings.NewReader(stdin), out: &out, err: &errb})
	return result{code, out.String(), errb.String()}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args", args: nil, wantCode: exitUsage, wantStderr: "Usage:"},
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "kubuniproxy dev"},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: "Commands:"},
		{name: "unknown", args: []string{"frobnicate"}, wantCode: exitUsage, wantStderr: `unknown command "frobnicate"`},
		{name: "serve help", args: []string{"serve", "-h"}, wantCode: exitOK, wantStderr: "-listen"},
		{name: "serve bad flag", args: []string{"serve", "-nope"}, wantCode: exitUsage},
		{name: "serve missing config", args: []string{"serve", "-config", "/nonexistent/k.yaml"}, wantCode: exitError, wantStderr: "no such file"},
		{name: "user no action", args: []string{"user"}, wantCode: exitUsage, wantStderr: "Actions:"},
		{name: "check-config missing file", args: []string{"check-config", "-config", "/nonexistent/k.yaml"}, wantCode: exitError, wantStderr: "no such file"},
		{name: "migrate bad action", args: []string{"migrate", "sideways"}, wantCode: exitUsage, wantStderr: "unknown action"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := runWith(t, context.Background(), "", tt.args...)
			if r.code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", r.code, tt.wantCode, r.stderr)
			}
			if !strings.Contains(r.stdout, tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", r.stdout, tt.wantStdout)
			}
			if !strings.Contains(r.stderr, tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", r.stderr, tt.wantStderr)
			}
		})
	}
}

func writeConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "proxy:\n  host: proxy.example.ac.ke\nlisten:\n  http: \"127.0.0.1:0\"\n  https: \"\"\n" +
		"database:\n  path: " + filepath.ToSlash(filepath.Join(dir, "k.db")) + "\n" +
		"resources:\n  - name: arXiv\n    url: https://arxiv.org/\n    domains: [arxiv.org]\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckConfigAndMigrate(t *testing.T) {
	path := writeConfig(t)
	ctx := context.Background()
	steps := []struct {
		args       []string
		wantStdout string
	}{
		{[]string{"check-config", "-config", path}, "OK (proxy host proxy.example.ac.ke, 1 resources)"},
		{[]string{"migrate", "-config", path, "status"}, "pending"},
		{[]string{"migrate", "-config", path}, "applied 1 migration(s)"},
		{[]string{"migrate", "-config", path, "status"}, "applied 20"},
		{[]string{"migrate", "-config", path, "down"}, "rolled back"},
	}
	for _, s := range steps {
		r := runWith(t, ctx, "", s.args...)
		if r.code != exitOK {
			t.Fatalf("%v: exit %d, stderr %s", s.args, r.code, r.stderr)
		}
		if !strings.Contains(r.stdout, s.wantStdout) {
			t.Fatalf("%v: stdout %q, want %q", s.args, r.stdout, s.wantStdout)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("KUBUNIPROXY_CONFIG", writeConfig(t))
	if r := runWith(t, context.Background(), "", "check-config"); r.code != exitOK {
		t.Fatalf("exit %d, stderr %s", r.code, r.stderr)
	}
}

func TestUserCommands(t *testing.T) {
	path := writeConfig(t)
	ctx := context.Background()

	if r := runWith(t, ctx, "", "user", "-config", path, "list"); r.code != exitError || !strings.Contains(r.stderr, "run: kubuniproxy migrate") {
		t.Fatalf("user before migrate: %+v", r)
	}
	if r := runWith(t, ctx, "", "migrate", "-config", path); r.code != exitOK {
		t.Fatal(r.stderr)
	}

	steps := []struct {
		stdin    string
		args     []string
		wantCode int
		want     string
	}{
		{"a-long-password-1\n", []string{"add", "-role", "super_admin", "-name", "Library Admin", "admin"}, exitOK, "created admin (super_admin)"},
		{"another-password-2\n", []string{"add", "admin"}, exitError, "already exists"},
		{"short\n", []string{"add", "bob"}, exitError, "password must be"},
		{"", []string{"add", "carol"}, exitError, "no password"},
		{"a-long-password-3\n", []string{"add", "-role", "root", "dave"}, exitUsage, `unknown role "root"`},
		{"a-long-password-3\n", []string{"add", "bad name"}, exitUsage, "invalid username"},
		{"a-new-password-99\n", []string{"passwd", "admin"}, exitOK, "password changed for admin"},
		{"", []string{"passwd", "nobody"}, exitError, "user not found"},
		{"", []string{"disable", "admin"}, exitOK, "admin disabled"},
		{"", []string{"enable", "admin"}, exitOK, "admin enabled"},
		{"", []string{"role", "admin", "library_admin"}, exitOK, "admin is now library_admin"},
		{"", []string{"role", "admin", "boss"}, exitUsage, "unknown role"},
		{"", []string{"list"}, exitOK, "admin"},
		{"", []string{"explode"}, exitUsage, "unknown action"},
	}
	for _, s := range steps {
		r := runWith(t, ctx, s.stdin, append([]string{"user", "-config", path}, s.args...)...)
		if r.code != s.wantCode || !strings.Contains(r.stdout+r.stderr, s.want) {
			t.Fatalf("user %v: exit %d, out %q err %q; want %d and %q", s.args, r.code, r.stdout, r.stderr, s.wantCode, s.want)
		}
	}
	r := runWith(t, ctx, "", "user", "-config", path, "list")
	if !strings.Contains(r.stdout, "library_admin") || !strings.Contains(r.stdout, "active") {
		t.Fatalf("list output:\n%s", r.stdout)
	}
}

func TestServeRefusesUnmigratedDatabase(t *testing.T) {
	r := runWith(t, context.Background(), "", "serve", "-config", writeConfig(t))
	if r.code != exitError || !strings.Contains(r.stderr, "kubuniproxy migrate") {
		t.Fatalf("serve before migrate: %+v", r)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeEndToEnd(t *testing.T) {
	path := writeConfig(t)
	bg := context.Background()
	if r := runWith(t, bg, "", "migrate", "-config", path); r.code != exitOK {
		t.Fatal(r.stderr)
	}
	addr := freePort(t)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan result, 1)
	go func() { done <- runWith(t, ctx, "", "serve", "-config", path, "-listen", addr) }()

	get := func(host, p string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(bg, http.MethodGet, "http://"+addr+p, nil)
		req.Host = host
		return http.DefaultTransport.RoundTrip(req)
	}
	var resp *http.Response
	var err error
	for i := 0; i < 50; i++ {
		if resp, err = get("anything", "/healthz"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("server did not start: %v", err)
	}
	_ = resp.Body.Close()

	checks := []struct {
		host, path string
		status     int
		body       string
	}{
		{"proxy.example.ac.ke", "/login", http.StatusOK, "Log in"},
		{"proxy.example.ac.ke:8080", "/", http.StatusSeeOther, ""},
		{"www-jstor-org.proxy.example.ac.ke", "/", http.StatusForbidden, "does not provide access to www.jstor.org"},
		{"arxiv-org.proxy.example.ac.ke", "/abs/1", http.StatusSeeOther, ""},
		{"other.example.org", "/", http.StatusNotFound, "not served"},
	}
	for _, c := range checks {
		resp, err := get(c.host, c.path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.status || !strings.Contains(string(b), c.body) {
			t.Errorf("%s%s: %d %q", c.host, c.path, resp.StatusCode, b)
		}
	}

	cancel()
	select {
	case r := <-done:
		if r.code != exitOK {
			t.Fatalf("serve exit %d: %s", r.code, r.stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	h := redirectToHTTPS("proxy.example.ac.ke", ":443")
	req := httptest.NewRequest(http.MethodGet, "http://proxy.example.ac.ke/login?url=x", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Location"); got != "https://proxy.example.ac.ke/login?url=x" {
		t.Fatalf("Location = %q", got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://evil.example/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign host: %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz on the redirect port: %d, want 200", rec.Code)
	}
	h = redirectToHTTPS("proxy.example.ac.ke", ":8443")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://proxy.example.ac.ke:8080/", nil))
	if got := rec.Header().Get("Location"); got != "https://proxy.example.ac.ke:8443/" {
		t.Fatalf("Location = %q", got)
	}
}

func TestCookieDomain(t *testing.T) {
	for in, want := range map[string]string{"localhost": "", "proxy.example.ac.ke": "proxy.example.ac.ke"} {
		if got := cookieDomain(in); got != want {
			t.Errorf("cookieDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
