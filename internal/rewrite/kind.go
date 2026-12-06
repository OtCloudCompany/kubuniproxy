package rewrite

import (
	"mime"
	"strings"
)

// Kind says how a response body is rewritten.
type Kind int

const (
	// None means the body is streamed untouched (PDFs, images, video).
	None Kind = iota
	// Markup is HTML or XHTML, rewritten with HTML.
	Markup
	// Plain is CSS, JavaScript or JSON, rewritten with Text.Copy.
	Plain
)

// Classify returns how a body with the given Content-Type is rewritten.
func Classify(contentType string) Kind {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	switch mt {
	case "text/html", "application/xhtml+xml":
		return Markup
	case "text/css", "text/javascript", "application/javascript", "application/x-javascript",
		"application/ecmascript", "text/ecmascript", "application/json", "text/json",
		"application/manifest+json":
		return Plain
	}
	if strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json") {
		return Plain
	}
	return None
}
