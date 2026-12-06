# 0005. Hostname mapping scheme

- Status: Accepted
- Date: 2026-12-06

## Context

Wildcard certificates cover one subdomain level, so a publisher hostname must
fit in one DNS label under the proxy host. The mapping must be reversible and
compatible with EZproxy's convention, which libraries already know.

## Decision

To map a publisher host to a proxy label:

1. Lowercase the host and convert IDNs to their ASCII (punycode, `xn--`) form.
2. Replace each `-` with `--`, then each `.` with `-`.
   `link-springer.example.com` becomes `link--springer-example-com`.
3. Use an alias instead when the host is not a plain letters-digits-hyphens
   name (for example it has an underscore), the result is longer than 63
   characters, the origin uses a non-default port, or its scheme differs from
   the configured scheme for that host. An alias is `kpx---` followed by 16
   base32 characters of a SHA-256 hash of the origin, stored in the database
   so it decodes back.

The origin scheme (https or http) comes from the resource configuration and
defaults to https.

Decoding is the reverse. It is unambiguous: a valid hostname never has a
hyphen next to a dot, so in a flattened label every run of hyphens is either
one long (a dot) or of even length (hyphens). A run of three, as in `kpx---`,
can only be an alias. A label that does not re-encode to itself is rejected.

## Consequences

- Hostname mapping gets table-driven and fuzz tests (`decode(encode(h)) == h`)
  for uppercase, IDNs, `xn--` labels, hyphens, ports and long labels.
- Aliased hosts need a database lookup to decode, which is cached in memory.
