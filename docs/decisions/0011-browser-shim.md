# 0011. Browser shim for URLs built at run time

- Status: Accepted
- Date: 2026-12-06

## Context

Server-side rewriting (ADR 0010) only sees complete URLs in a response.
Single-page applications such as DSpace 7 (KaruSpace) build API URLs in the
browser from parts, for example `"https://" + rest.host + "/server/api"`.
Those requests go straight to the publisher, are refused by CORS, and the
application shows an error. Phase 0 must support KaruSpace.

## Decision

- Every proxied HTML document gets a `<script src>` for the shim right
  after `<head>`. The tag is short, so a `<meta charset>` stays within the
  first 1024 bytes. The shim is served by the proxy host at `/kpx/shim.js`
  with the hostname rules filled in, and browsers cache one copy for every
  publisher.
- HTML fetched by scripts (`Sec-Fetch-Dest` other than document, iframe,
  frame, embed or object) is not given the shim, so fragments arrive as
  published.
- The shim maps URLs exactly as the server does: whitelisted hosts only,
  flattened when the server would flatten them; hosts that need an alias go
  through `/login?qurl=` on the proxy host, which redirects.
- It wraps `fetch`, `XMLHttpRequest.open`, `EventSource`, `WebSocket`,
  `navigator.sendBeacon`, `window.open`, `history.pushState/replaceState`,
  `Element.setAttribute` for URL attributes and `srcset`, and the URL
  properties of links, scripts, images, frames, media, forms and objects.
- Service worker registration is refused, because a worker's requests
  would bypass the shim.

## Consequences

- Not covered yet: `location.assign`/`location.href =` with an absolute
  publisher URL (browsers do not allow wrapping `Location`), HTML inserted
  with `innerHTML`, web workers and dynamic `import()`. Server-side
  rewriting catches most of these when the URL is a literal.
- A script calling another proxied publisher host is a cross-origin request
  on the proxy; the session cookie is not sent unless the publisher's CORS
  answer allows credentials. Same-host calls (DSpace's REST API) are
  unaffected.
- The browser test `TestShimInBrowser` runs a DSpace-like page in headless
  Chromium: `KPX_E2E=1 go test ./internal/proxy -run ShimInBrowser`
  (needs node with Playwright). CI does not run it yet.
