// Package rewrite rewrites proxied responses (HTML, CSS, JavaScript, JSON
// and header values) so links to publisher hosts point at the proxy. Binary
// content such as PDFs is not rewritten. See docs/decisions/0010.
package rewrite
