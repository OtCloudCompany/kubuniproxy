# 0003. Go 1.27, standard library first

- Status: Accepted
- Date: 2026-12-06

## Context

The brief chooses Go for streaming performance and single-binary installs at
institutions with limited IT capacity. Every dependency is code we must audit
and keep patched across many customer installs.

## Decision

- Use Go 1.27, the current stable release, and move to each new stable release
  within one minor version.
- Prefer the standard library: `net/http` with the pattern-based `ServeMux`,
  `net/http/httputil.ReverseProxy`, `log/slog` for structured logs, and `flag`
  for subcommands.
- Allowed dependencies, added only when a step needs them:
  `golang.org/x/net` (HTML tokenizer, IDNA), `golang.org/x/crypto` (Argon2id),
  `go.yaml.in/yaml/v3` (config), `github.com/pressly/goose/v3` (migrations),
  `modernc.org/sqlite` (database).
- CI runs golangci-lint, `go test -race`, govulncheck and a static build on
  every push and pull request.

## Options considered

- Web frameworks (Gin, Echo, chi): not needed now that `ServeMux` supports
  methods and path patterns.
- CLI frameworks (cobra): five subcommands do not justify the dependency.

## Consequences

- Few dependencies keep govulncheck reports short and builds reproducible.
- The `internal/tls` package shares its name with `crypto/tls`; import it with
  an alias where both are used.
