# 0007. Wildcard TLS through acme-dns

- Status: Proposed (needs DNS changes from the product owner)
- Date: 2026-12-06

## Context

Proxy-by-hostname needs a wildcard certificate for `*.kubuniproxy.otcloud.co.ke`,
which Let's Encrypt issues only through the DNS-01 challenge. The DNS host for
otcloud.co.ke has no API, so challenge records cannot be created automatically
at the DNS host itself.

## Decision

Run acme-dns on the dev server and delegate only the challenge name to it:

- `auth.kubuniproxy.otcloud.co.ke` NS `kubuniproxy.otcloud.co.ke`
- `_acme-challenge.kubuniproxy.otcloud.co.ke` CNAME
  `<id>.auth.kubuniproxy.otcloud.co.ke`

`lego` with its acme-dns provider issues and renews the certificate for
`kubuniproxy.otcloud.co.ke` and `*.kubuniproxy.otcloud.co.ke` from a systemd
timer. KubuniProxy loads the certificate files and reloads them when they
change. Built-in ACME (Phase 2) reuses the same delegation.

## Options considered

- Manual TXT record every 60 days: no setup, but renewals depend on a person.
  This is the fallback if the NS record cannot be created.
- Moving the zone to a DNS provider with an API: more change than the dev
  server needs.

## Consequences

- The EC2 security group must allow UDP and TCP port 53 to the dev server.
- Institutions can use the same pattern, or a supported DNS provider API.
