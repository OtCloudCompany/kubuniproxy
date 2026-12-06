# 0006. Native systemd deploy, no Docker for now

- Status: Accepted
- Date: 2026-12-06

## Context

The product owner decided on 6 December 2026 not to use Docker for now. The
project's workflow is: write code locally, push to GitHub, then pull and deploy
on the test server.

## Decision

- The dev server runs KubuniProxy as a native binary under a systemd unit, as a
  dedicated `kubuniproxy` user, with `CAP_NET_BIND_SERVICE` to bind ports 80
  and 443.
- Paths: binary in `/opt/kubuniproxy`, config in `/etc/kubuniproxy/`, data in
  `/var/lib/kubuniproxy/`.
- `deploy/dev/deploy.sh` on the server runs `git pull`, `make build`,
  `kubuniproxy migrate`, `kubuniproxy check-config` and restarts the service.
  Go is installed on the server for this.

## Consequences

- Deploys are a single script and need no registry.
- The same unit file becomes the basis of the .deb package. Docker and Compose
  stay in Phase 2 and need a new decision before they are built.
