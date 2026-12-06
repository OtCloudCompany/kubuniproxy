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
3. If the result is longer than 63 characters, or the origin uses a non-default
   port, use an alias instead: `h-` followed by a short base32 hash of the
   origin, stored in the database so it decodes back.

The origin scheme (https or http) comes from the resource configuration and
defaults to https.

Decoding is the reverse. It is unambiguous for valid hostnames: a valid label
never starts or ends with `-`, so `---` never appears in an encoded name.

## Consequences

- Hostname mapping gets table-driven and fuzz tests (`decode(encode(h)) == h`)
  for uppercase, IDNs, `xn--` labels, hyphens, ports and long labels.
- Aliased hosts need a database lookup to decode, which is cached in memory.
