# 0010. Response rewriting

- Status: Accepted
- Date: 2026-12-06

## Context

Section 4 of the brief: pages served through the proxy must keep the user on
proxy hostnames, or links, scripts and API calls go straight to the publisher
and fail off campus. Rewriting must not corrupt binary files, must stream
(large pages and PDFs), and should change as little as possible.

## Decision

- Only absolute publisher origins (`https://host[:port]`) are rewritten.
  Relative URLs already resolve against the proxy hostname. An origin is
  rewritten only when its host is whitelisted; other sites are left alone,
  so the browser leaves the proxy for them.
- HTML is streamed through the `x/net/html` tokenizer. Origins are rewritten
  in attribute values (including `srcset`, `style`, event handlers and
  protocol-relative `//host` values) and inside `<script>` (JavaScript and
  JSON types) and `<style>`. Text that readers see, such as a citation that
  quotes a URL, is never changed. `integrity` attributes are removed,
  because rewritten files no longer match their hashes.
- CSS, JavaScript and JSON (including `application/*+json`, which DSpace's
  REST API uses) are streamed through a text rewriter that also handles the
  JSON-escaped form `https:\/\/host`. XML is left alone so harvested
  metadata is not altered.
- Headers: `Location`, `Content-Location`, `Refresh`, `Link` and
  `Access-Control-Allow-Origin` are rewritten. `Content-Security-Policy`
  is removed.
- Compression: the proxy asks publishers for gzip only (and only when the
  browser accepts gzip), decodes it for rewritable responses and sends them
  uncompressed. Other bodies pass through untouched, in their original
  encoding. A rewritable body in an encoding the proxy cannot decode is
  passed through unmodified. Range responses (206) are not rewritten.
- Requests are mapped the other way (amended 2026-12-06): proxy URLs in
  the query string (plain or percent-encoded) and in small JSON, form,
  plain-text and `text/uri-list` bodies (up to 1 MiB) are turned back into
  publisher URLs. Apps such as DSpace send object URLs they received back to
  the server, for example `?uri=` in authorization checks; without this
  DSpace's admin menu stays empty.
- Rewriting happens in a goroutine feeding a pipe; closing the response
  closes the upstream body too.

## Consequences

- Single-page applications that build URLs from parts (a bare hostname plus
  a path) or call `fetch` with absolute URLs computed at run time still
  escape the proxy. ADR 0011 adds a browser shim for these (KaruSpace).
- Rewritten responses are sent uncompressed. Compressing towards the
  browser can be added later if bandwidth matters.
- Fixtures in `testing/fixtures/rewrite` are golden tests: after changing
  the rewriter, review the diff and regenerate with
  `go test ./internal/rewrite -update`.
