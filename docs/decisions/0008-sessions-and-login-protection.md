# 0008. Sessions, CSRF and login protection

- Status: Accepted
- Date: 2026-12-06

## Context

Section 4 and 7.1 of the brief require secure session cookies scoped to the
proxy domain, configurable idle and absolute timeouts, admin-killable
sessions, CSRF protection on login, logout and admin forms, and login rate
limiting with lockout. Proxied publisher pages run on sibling subdomains of
the proxy host, so they are same-site with the login page but must not be
able to submit its forms.

## Decision

- Sessions live in memory (`internal/session`), keyed by a 256-bit random
  id. A new id is issued at every login, and any session the browser
  already had is destroyed (no session fixation). Each session owns a
  server-side cookie jar for publisher cookies.
- The session cookie `kp_session` is `HttpOnly`, `SameSite=Lax`, `Secure`
  whenever HTTPS is served, and has `Domain=<proxy host>` so proxied
  subdomains receive it. It has no expiry; the server enforces the idle and
  absolute timeouts.
- CSRF uses two independent checks: Go's `http.CrossOriginProtection`
  (Sec-Fetch-Site and Origin headers; it refuses same-site requests from
  proxied pages) on every portal request, and a form token: a
  double-submit cookie for the login form and a per-session token for
  forms inside a session.
- Logins are limited per client address (20 attempts a minute) and per
  username (5 failures in 15 minutes lock it for 15 minutes). Unknown
  usernames get the same message and take the same time as wrong
  passwords.
- Local passwords use Argon2id with OWASP parameters (19 MiB, t=2, p=1),
  stored in PHC format, minimum 12 characters.

## Consequences

- Restarting the server logs everyone out. Redis-backed sessions for
  multi-instance installs stay a later option.
- Lockouts and rate limits are per instance and reset on restart.
- A single-label proxy host such as `localhost` gets a host-only cookie,
  because browsers ignore `Domain=localhost`; proxied subdomains then need
  a different hand-off. This only affects local development.
