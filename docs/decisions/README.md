# Architecture decision records

Each ADR records one decision: its context, the decision, the options weighed
and the consequences. ADRs are numbered in order and never renumbered. To change
a decision, write a new ADR that supersedes the old one and mark the old one
"Superseded by NNNN".

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-rewriting-reverse-proxy-core.md) | Rewriting reverse proxy as the core | Accepted |
| [0003](0003-go-stdlib-first.md) | Go 1.27, standard library first | Accepted |
| [0004](0004-sqlite-without-cgo.md) | SQLite without cgo, embedded migrations | Accepted |
| [0005](0005-hostname-mapping.md) | Hostname mapping scheme | Accepted |
| [0006](0006-native-systemd-deploy.md) | Native systemd deploy, no Docker for now | Accepted |
| [0007](0007-wildcard-tls-acme-dns.md) | Wildcard TLS through acme-dns | Proposed |
| [0008](0008-sessions-and-login-protection.md) | Sessions, CSRF and login protection | Accepted |
| [0009](0009-egress-and-ssrf-protection.md) | Egress and SSRF protection | Accepted |
| [0010](0010-response-rewriting.md) | Response rewriting | Accepted |
| [0011](0011-browser-shim.md) | Browser shim for URLs built at run time | Accepted |
