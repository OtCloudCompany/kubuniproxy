package rewrite

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// OriginMapper returns the proxy origin (such as
// "https://www-jstor-org.proxy.example") for a publisher origin, or false
// when the origin is not proxied. host is lowercase; port is 0 when absent.
type OriginMapper func(scheme, host string, port int) (string, bool)

// originRE matches an absolute http(s) origin, including the JSON-escaped
// form "https:\/\/host".
var originRE = regexp.MustCompile(`(?i)\b(https?):(\\?/\\?/)([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(:[0-9]{1,5})?`)

// maxOriginLen bounds how long a matched origin can be, so streaming
// rewriting knows how much input to hold back between chunks.
const maxOriginLen = 300

// Text rewrites publisher origins inside text: scripts, JSON, CSS and
// header values. Relative URLs need no change, because the browser already
// resolves them against the proxied host.
type Text struct {
	Map OriginMapper
}

// replace rewrites one match given its submatch indexes.
func (t Text) replace(src []byte, m []int) ([]byte, bool) {
	scheme := strings.ToLower(string(src[m[2]:m[3]]))
	slashes := src[m[4]:m[5]]
	host := strings.ToLower(string(src[m[6]:m[7]]))
	port := 0
	if m[8] >= 0 {
		p, err := strconv.Atoi(string(src[m[8]+1 : m[9]]))
		if err != nil || p > 65535 {
			return nil, false
		}
		port = p
	}
	proxied, ok := t.Map(scheme, host, port)
	if !ok {
		return nil, false
	}
	if bytes.Equal(slashes, []byte(`\/\/`)) {
		proxied = strings.Replace(proxied, "://", `:\/\/`, 1)
	}
	return []byte(proxied), true
}

// Bytes rewrites every publisher origin in src.
func (t Text) Bytes(src []byte) []byte {
	out, _ := t.rewrite(src, len(src))
	return out
}

// String rewrites every publisher origin in s.
func (t Text) String(s string) string { return string(t.Bytes([]byte(s))) }

// rewrite processes matches that start before limit and returns the
// rewritten prefix and how many input bytes it consumed.
func (t Text) rewrite(src []byte, limit int) ([]byte, int) {
	var out bytes.Buffer
	last := 0
	for _, m := range originRE.FindAllSubmatchIndex(src, -1) {
		if m[0] >= limit {
			break
		}
		if r, ok := t.replace(src, m); ok {
			out.Write(src[last:m[0]])
			out.Write(r)
		} else {
			out.Write(src[last:m[1]])
		}
		last = m[1]
	}
	if last < limit {
		out.Write(src[last:limit])
		last = limit
	}
	return out.Bytes(), last
}

// Copy streams r to w, rewriting publisher origins. It holds back a short
// tail between reads so origins split across reads are still found.
func (t Text) Copy(w io.Writer, r io.Reader) error {
	buf := make([]byte, 0, 64<<10)
	chunk := make([]byte, 32<<10)
	for {
		n, err := r.Read(chunk)
		buf = append(buf, chunk[:n]...)
		eof := err == io.EOF
		if err != nil && !eof {
			return err
		}
		limit := len(buf)
		if !eof {
			limit -= maxOriginLen
		}
		if limit > 0 {
			out, used := t.rewrite(buf, limit)
			if _, werr := w.Write(out); werr != nil {
				return werr
			}
			buf = append(buf[:0], buf[used:]...)
		}
		if eof {
			if len(buf) > 0 {
				_, werr := w.Write(buf)
				return werr
			}
			return nil
		}
	}
}

// encodedOriginRE matches a percent-encoded origin such as
// "https%3A%2F%2Fhost%3A8080", as found in query strings and form bodies.
var encodedOriginRE = regexp.MustCompile(`(?i)\b(https?)%3A%2F%2F([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)(%3A[0-9]{1,5})?`)

// Encoded rewrites both plain and percent-encoded origins in s. It is used
// on request query strings and bodies, where URLs are often encoded.
func (t Text) Encoded(s []byte) []byte {
	s = t.Bytes(s)
	var out bytes.Buffer
	last := 0
	for _, m := range encodedOriginRE.FindAllSubmatchIndex(s, -1) {
		scheme := strings.ToLower(string(s[m[2]:m[3]]))
		host := strings.ToLower(string(s[m[4]:m[5]]))
		port := 0
		if m[6] >= 0 {
			p, err := strconv.Atoi(string(s[m[6]+3 : m[7]]))
			if err != nil || p > 65535 {
				continue
			}
			port = p
		}
		mapped, ok := t.Map(scheme, host, port)
		if !ok {
			continue
		}
		out.Write(s[last:m[0]])
		out.WriteString(strings.NewReplacer(":", "%3A", "/", "%2F").Replace(mapped))
		last = m[1]
	}
	if last == 0 {
		return s
	}
	out.Write(s[last:])
	return out.Bytes()
}
