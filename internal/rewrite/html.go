package rewrite

import (
	"errors"
	"io"
	"strings"

	"golang.org/x/net/html"
)

// HTMLOptions configure HTML rewriting.
type HTMLOptions struct {
	// HeadInject is inserted right after the opening <head> tag (or before
	// the first other tag when there is no <head>). Step 7 uses it for the
	// client-side shim.
	HeadInject string
}

// scriptTypes whose contents are rewritten. Other script types (templates,
// text/plain) are left alone.
func rewritableScript(typ string) bool {
	typ = strings.ToLower(strings.TrimSpace(typ))
	switch typ {
	case "", "module", "text/javascript", "application/javascript", "application/json",
		"application/ld+json", "importmap", "speculationrules":
		return true
	}
	return strings.HasSuffix(typ, "+json")
}

// HTML streams an HTML document from r to w, rewriting publisher origins in
// attribute values, inline scripts and styles. Text a reader sees on the
// page (such as a citation with a URL in it) is never changed. Subresource
// integrity attributes are removed, because rewritten scripts and styles
// no longer match their hashes.
func HTML(w io.Writer, r io.Reader, t Text, opts HTMLOptions) error {
	z := html.NewTokenizer(r)
	injected := opts.HeadInject == ""
	inject := func() error {
		if injected {
			return nil
		}
		injected = true
		_, err := io.WriteString(w, opts.HeadInject)
		return err
	}
	rawRewrite := false // inside a script or style whose text we rewrite

	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if errors.Is(z.Err(), io.EOF) {
				return nil
			}
			return z.Err()

		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			name := tok.Data
			if !injected && name != "html" && name != "head" {
				if err := inject(); err != nil {
					return err
				}
			}
			changed := false
			typ := ""
			kept := tok.Attr[:0]
			for _, a := range tok.Attr {
				switch {
				case a.Namespace == "" && a.Key == "integrity":
					changed = true
					continue
				case a.Key == "type":
					typ = a.Val
				}
				if v := rewriteAttr(t, a.Val); v != a.Val {
					a.Val = v
					changed = true
				}
				kept = append(kept, a)
			}
			tok.Attr = kept
			if changed {
				if _, err := io.WriteString(w, tok.String()); err != nil {
					return err
				}
			} else if _, err := w.Write(z.Raw()); err != nil {
				return err
			}
			rawRewrite = tt == html.StartTagToken &&
				((name == "script" && rewritableScript(typ)) || name == "style")
			if name == "head" && tt == html.StartTagToken {
				if err := inject(); err != nil {
					return err
				}
			}

		case html.TextToken:
			raw := z.Raw()
			if rawRewrite {
				raw = t.Bytes(raw)
			}
			if _, err := w.Write(raw); err != nil {
				return err
			}

		case html.EndTagToken:
			rawRewrite = false
			if _, err := w.Write(z.Raw()); err != nil {
				return err
			}

		default: // comments, doctype
			if _, err := w.Write(z.Raw()); err != nil {
				return err
			}
		}
	}
}

// rewriteAttr rewrites publisher origins in an attribute value. It also
// handles protocol-relative values such as "//cdn.example.org/x.js".
func rewriteAttr(t Text, v string) string {
	if !strings.Contains(v, "//") {
		return v
	}
	trimmed := strings.TrimLeft(v, " \t\n\r")
	if strings.HasPrefix(trimmed, "//") {
		lead := v[:len(v)-len(trimmed)]
		out := t.String("https:" + trimmed)
		if rest, ok := strings.CutPrefix(out, "https:"); ok && rest == trimmed {
			return v // not a proxied host
		}
		return lead + out
	}
	return string(t.Bytes([]byte(v)))
}
