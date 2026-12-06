# Client-side rewriting shim

A small script injected into proxied HTML pages. It rewrites URLs that page
JavaScript builds at runtime (`fetch`, `XMLHttpRequest`, `window.location`,
`history.pushState`, element `src`/`href`, WebSocket URLs) to proxy hostnames.

A first version lands in Phase 0 step 7, scoped to what DSpace 7+ (KaruSpace)
needs. The full shim is Phase 1.
