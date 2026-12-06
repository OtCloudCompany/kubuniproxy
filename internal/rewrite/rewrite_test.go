package rewrite

import (
	"bytes"
	"compress/gzip"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

var update = flag.Bool("update", false, "rewrite golden files")

// testMapper proxies hosts under example.org and karu.ac.ke the way the
// hostname mapper would, on proxy.example.
func testMapper(scheme, host string, port int) (string, bool) {
	if !strings.HasSuffix(host, "example.org") && !strings.HasSuffix(host, "karu.ac.ke") {
		return "", false
	}
	if scheme != "https" || port != 0 && port != 443 {
		return "https://kpx---alias.proxy.example", true
	}
	h := strings.ReplaceAll(strings.ReplaceAll(host, "-", "--"), ".", "-")
	return "https://" + h + ".proxy.example", true
}

var tm = Text{Map: testMapper}

func TestTextBytes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://journals.example.org/a", "https://journals-example-org.proxy.example/a"},
		{`"https:\/\/journals.example.org\/a"`, `"https:\/\/journals-example-org.proxy.example\/a"`},
		{"HTTPS://Journals.Example.ORG/x", "https://journals-example-org.proxy.example/x"},
		{"https://journals.example.org:443/x", "https://journals-example-org.proxy.example/x"},
		{"http://journals.example.org/x", "https://kpx---alias.proxy.example/x"},
		{"https://journals.example.org:8443/x", "https://kpx---alias.proxy.example/x"},
		{"https://elsewhere.example/x", "https://elsewhere.example/x"},
		{"see https://a.example.org and https://b.example.org.", "see https://a-example-org.proxy.example and https://b-example-org.proxy.example."},
		{"xhttps://journals.example.org", "xhttps://journals.example.org"},
		{"https://journals.example.org:99999/x", "https://journals.example.org:99999/x"},
		{"relative/path and //nothing", "relative/path and //nothing"},
	}
	for _, c := range cases {
		if got := tm.String(c.in); got != c.want {
			t.Errorf("String(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestTextCopyAcrossReads(t *testing.T) {
	var in strings.Builder
	for range 5000 {
		in.WriteString("x https://journals.example.org/p y ")
	}
	want := tm.String(in.String())
	var half bytes.Buffer
	if err := tm.Copy(&half, iotest.HalfReader(strings.NewReader(in.String()))); err != nil {
		t.Fatal(err)
	}
	if half.String() != want {
		t.Error("half reads: streamed output differs from whole-buffer output")
	}
	var out bytes.Buffer
	if err := tm.Copy(&out, iotest.OneByteReader(strings.NewReader(in.String()[:5000]))); err != nil {
		t.Fatal(err)
	}
	if out.String() != tm.String(in.String()[:5000]) {
		t.Error("one-byte reads: output differs")
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Kind{
		"text/html; charset=utf-8":           Markup,
		"application/xhtml+xml":              Markup,
		"text/css":                           Plain,
		"application/javascript":             Plain,
		"application/json;charset=UTF-8":     Plain,
		"application/hal+json;charset=UTF-8": Plain,
		"application/pdf":                    None,
		"image/svg+xml":                      None,
		"application/xml":                    None,
		"":                                   None,
	}
	for ct, want := range cases {
		if got := Classify(ct); got != want {
			t.Errorf("Classify(%q) = %v, want %v", ct, got, want)
		}
	}
}

func TestHTMLInject(t *testing.T) {
	cases := map[string]string{
		"<!DOCTYPE html><html><head><title>t</title></head></html>": "<!DOCTYPE html><html><head>[X]<title>t</title></head></html>",
		"<html><body>b</body></html>":                               "<html>[X]<body>b</body></html>",
		"<p>fragment</p>":                                           "[X]<p>fragment</p>",
	}
	for in, want := range cases {
		var out bytes.Buffer
		if err := HTML(&out, strings.NewReader(in), tm, HTMLOptions{HeadInject: "[X]"}); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("inject %q = %q, want %q", in, out.String(), want)
		}
	}
}

// TestGolden rewrites each fixture in testing/fixtures/rewrite and compares
// it with its .golden file. Run with -update to regenerate after review.
func TestGolden(t *testing.T) {
	dir := filepath.Join("..", "..", "testing", "fixtures", "rewrite")
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, in := range files {
		if strings.HasSuffix(in, ".golden") {
			continue
		}
		n++
		t.Run(filepath.Base(in), func(t *testing.T) {
			src, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if strings.HasSuffix(in, ".html") {
				err = HTML(&out, iotest.HalfReader(bytes.NewReader(src)), tm, HTMLOptions{})
			} else {
				err = tm.Copy(&out, iotest.HalfReader(bytes.NewReader(src)))
			}
			if err != nil {
				t.Fatal(err)
			}
			golden := in + ".golden"
			if *update {
				if err := os.WriteFile(golden, out.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/rewrite -update)", err)
			}
			if !bytes.Equal(out.Bytes(), want) {
				t.Errorf("output differs from %s:\n%s", golden, out.String())
			}
		})
	}
	if n == 0 {
		t.Fatal("no fixtures found")
	}
}

func TestGzipFixtureRoundTrip(t *testing.T) {
	// Guards the engine's assumption that gzip.Reader yields the same bytes.
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write([]byte("https://journals.example.org/"))
	_ = w.Close()
	r, err := gzip.NewReader(&z)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := tm.Copy(&out, r); err != nil {
		t.Fatal(err)
	}
	if out.String() != "https://journals-example-org.proxy.example/" {
		t.Errorf("got %q", out.String())
	}
}

func TestEncoded(t *testing.T) {
	cases := []struct{ in, want string }{
		{"uri=https%3A%2F%2Fjournals.example.org%2Fapi%2Fsites%2F1&feature=x",
			"uri=https%3A%2F%2Fjournals-example-org.proxy.example%2Fapi%2Fsites%2F1&feature=x"},
		{"uri=HTTPS%3a%2f%2fjournals.example.org%3A8443%2Fx", "uri=https%3A%2F%2Fkpx---alias.proxy.example%2Fx"},
		{"https://journals.example.org/a\nhttps://elsewhere.example/b", "https://journals-example-org.proxy.example/a\nhttps://elsewhere.example/b"},
		{"q=https%3A%2F%2Felsewhere.example%2F", "q=https%3A%2F%2Felsewhere.example%2F"},
	}
	for _, c := range cases {
		if got := string(tm.Encoded([]byte(c.in))); got != c.want {
			t.Errorf("Encoded(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
