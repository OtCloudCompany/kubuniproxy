# KubuniProxy

KubuniProxy is an off-campus access proxy for academic libraries, in the class of
EZproxy and MyLOFT. A library user logs in once, and KubuniProxy fetches licensed
e-resources on their behalf from inside the institution's network, so publishers
see the institution's IP address.

It is a rewriting reverse proxy ("proxy by hostname"): `www.jstor.org` is served
as `www-jstor-org.<proxy host>`, and existing EZproxy-style links
(`https://<proxy host>/login?url=<target>`) keep working.

> Status: Phase 0 (spike). Not ready for real users.

## Building

You need Go (the version in `go.mod`) and, for linting, golangci-lint v2.

```sh
make test    # go test -race ./...
make lint    # golangci-lint run
make build   # static binary in bin/kubuniproxy
./bin/kubuniproxy version
```

To try it locally with the development config (plain HTTP on localhost):

```sh
go run ./cmd/kubuniproxy migrate -config deploy/config.dev.yaml
go run ./cmd/kubuniproxy user -config deploy/config.dev.yaml add -role super_admin admin
go run ./cmd/kubuniproxy serve -config deploy/config.dev.yaml
# open http://kubuni.localhost:8080/login in Chrome, Edge or Firefox
```

## Configuration

KubuniProxy reads a YAML file, by default `/etc/kubuniproxy/config.yaml`
(override with `-config` or `KUBUNIPROXY_CONFIG`). Start from
[deploy/config.example.yaml](deploy/config.example.yaml).

```sh
kubuniproxy check-config -config config.yaml   # validate, listing every problem
kubuniproxy migrate -config config.yaml         # create or upgrade the database
kubuniproxy migrate -config config.yaml status  # show applied migrations
kubuniproxy user -config config.yaml add -role super_admin admin  # first admin
kubuniproxy user -config config.yaml list
```

## Repository layout

| Path | Contents |
| --- | --- |
| `cmd/kubuniproxy/` | Main binary: `serve`, `check-config`, `migrate`, `user`, `version` |
| `internal/auth/` | Authentication backends: local, Koha, LDAP, OIDC, SAML |
| `internal/session/` | Sessions and the server-side cookie jar |
| `internal/proxy/` | Hostname mapping, forwarding, egress interface |
| `internal/rewrite/` | HTML, CSS, JavaScript and header rewriting |
| `internal/config/` | YAML config, EZproxy stanza parser, validation |
| `internal/abuse/` | Rate limits, download thresholds, anomaly detection |
| `internal/portal/` | User-facing pages: login, logout, e-resource menu |
| `internal/store/` | SQLite database, migrations and stores |
| `internal/admin/` | Admin portal handlers and templates |
| `internal/stats/` | Access logs, aggregation, export |
| `internal/tls/` | Certificate loading and ACME |
| `web/shim/` | Client-side URL rewriting JavaScript |
| `testing/mockpublisher/` | IP-restricted test publisher |
| `testing/fixtures/` | Golden rewriting fixtures |
| `deploy/` | systemd unit, deploy scripts, packaging |
| `docs/` | Install, admin and user docs; decisions in `docs/decisions/` |

## Decisions

Architecture decisions are recorded as ADRs in [docs/decisions](docs/decisions/).
