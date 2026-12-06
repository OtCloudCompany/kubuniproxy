# 0002. Rewriting reverse proxy as the core

- Status: Accepted
- Date: 2026-12-06

## Context

Libraries need off-campus users to reach IP-authenticated publisher content.
Two proven models exist: a rewriting reverse proxy (EZproxy style) and an
authenticated forward proxy with a browser extension (MyLOFT style). The brief
makes the rewriting reverse proxy a MUST.

## Decision

Build a proxy-by-hostname rewriting reverse proxy as the core product. Keep
authentication, sessions and authorisation in their own packages
(`internal/auth`, `internal/session`) with no dependency on the rewriting
engine, so a forward-proxy mode (HTTPS CONNECT with per-user auth) can reuse
them later. All outbound publisher traffic goes through one egress interface in
`internal/proxy`, so a remote on-campus egress agent can be added later.

## Options considered

- Rewriting reverse proxy: no install for users; existing `?url=` links from
  Koha, A-Z lists and LibGuides keep working; JavaScript-heavy sites need a
  client-side shim.
- Forward proxy with extension: robust, no rewriting, but every user must
  install software and plain links stop working. Kept as a later mode.

## Consequences

- Response rewriting and the JavaScript shim are the main source of
  complexity and need golden-fixture and browser tests.
- Phase 0 already includes a first shim, because KaruSpace (DSpace 7+, Angular)
  is in the Phase 0 acceptance list.
