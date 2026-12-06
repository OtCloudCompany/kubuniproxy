# 0009. Egress and SSRF protection

- Status: Accepted
- Date: 2026-12-06

## Context

Section 7.1 of the brief: the proxy must never be an open relay, and must
refuse private, loopback, link-local and metadata addresses, checked after
DNS resolution and on every redirect. Section 3.4: all publisher traffic
goes through one egress interface.

## Decision

- Two independent gates: the whitelist (only hosts listed in a resource, or
  under one of its domains) and the egress address check. A request must
  pass both.
- `proxy.Egress` resolves names itself and dials only addresses outside a
  block list (RFC 1918, loopback, link-local and 169.254.169.254, CGNAT,
  multicast, reserved, documentation, unique-local IPv6, and NAT64/6to4
  ranges that can embed IPv4). The dialer's `Control` hook checks the
  address again at connect time, so a DNS answer cannot change between
  check and connect.
- Only ports 80 and 443 are dialled by default.
- The proxy never follows redirects itself. A publisher redirect is
  rewritten to the proxy hostname and the browser makes a new request,
  which passes the whitelist and egress checks again.
- The environment's HTTP proxy settings are ignored, so they cannot route
  around the checks.
- Cookies a publisher sets with `Set-Cookie` stay in the user's server-side
  jar. Cookies its scripts set in the browser on the proxied host (such as
  the AWS WAF `aws-waf-token`) are passed on (amended 2026-12-06), except
  the proxy's own `kp_session`; the jar wins on a name clash. Without this,
  bot checks that set their token from JavaScript loop forever.
- Requests to publishers drop `Proxy-Authorization`
  and all forwarding headers (the publisher must see only the institution's
  address). `Authorization` is forwarded (amended 2026-12-06): the proxy
  never sets it, and publisher apps such as DSpace 7 send their login token
  in it, so dropping it broke KaruSpace login. `Referer` and `Origin` are mapped back to publisher URLs, or
  dropped when they point elsewhere.

## Consequences

- A publisher that is reachable only on a private address (for example an
  on-campus server) needs an explicit `AllowNets` exemption, which a
  future config option will expose.
- Publishers on unusual ports need the port added to the allowed set.
