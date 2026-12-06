package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
		{name: "not implemented", args: []string{"user"}, wantCode: exitNotImplemented, wantStderr: "not implemented"},
		{name: "check-config missing file", args: []string{"check-config", "-config", "/nonexistent/k.yaml"}, wantCode: exitError, wantStderr: "no such file"},
		{name: "migrate bad action", args: []string{"migrate", "sideways"}, wantCode: exitUsage, wantStderr: "unknown action"},
		{name: "serve help", args: []string{"serve", "-h"}, wantCode: exitOK, wantStderr: "-listen"},
		{name: "serve bad flag", args: []string{"serve", "-nope"}, wantCode: exitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tt.args, &stdout, &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestServeShutsDownOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := run(ctx, []string{"serve", "-listen", "127.0.0.1:0"}, &bytes.Buffer{}, &stderr); code != exitOK {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
}

func TestHealthz(t *testing.T) {
	srv := httptest.NewServer(newMux())
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func writeConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "proxy:\n  host: proxy.example.ac.ke\nlisten:\n  https: \"\"\n" +
		"database:\n  path: " + filepath.ToSlash(filepath.Join(dir, "k.db")) + "\n"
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
		{[]string{"check-config", "-config", path}, "OK (proxy host proxy.example.ac.ke, 0 resources)"},
		{[]string{"migrate", "-config", path, "status"}, "pending"},
		{[]string{"migrate", "-config", path}, "applied 1 migration(s)"},
		{[]string{"migrate", "-config", path, "status"}, "applied 20"},
		{[]string{"migrate", "-config", path, "down"}, "rolled back"},
	}
	for _, s := range steps {
		var stdout, stderr bytes.Buffer
		if code := run(ctx, s.args, &stdout, &stderr); code != exitOK {
			t.Fatalf("%v: exit %d, stderr %s", s.args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), s.wantStdout) {
			t.Fatalf("%v: stdout %q, want %q", s.args, stdout.String(), s.wantStdout)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("KUBUNIPROXY_CONFIG", writeConfig(t))
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"check-config"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit %d, stderr %s", code, stderr.String())
	}
}
