# 0004. SQLite without cgo, embedded migrations

- Status: Accepted
- Date: 2026-12-06

## Context

The brief asks for SQLite by default, PostgreSQL as an option for large
institutions, and a migration tool. The database will hold local users,
resources and EZproxy stanzas (harvested and user-added), blocks, the admin
audit log and usage statistics.

## Decision

- Use `modernc.org/sqlite`, a pure-Go driver, so the binary stays static and
  cross-compiles without a C toolchain.
- Use goose with SQL migrations embedded in the binary through `embed`, applied
  by `kubuniproxy migrate` and checked at `serve` start-up.
- Put all database access behind store interfaces, so a PostgreSQL
  implementation can be added without touching handlers.
- Resources carry a `source` column (`config`, `harvested` or `custom`) from
  the first migration, so resources from the config file, harvested EZproxy
  stanzas and user-added stanzas share one model.

## Options considered

- `mattn/go-sqlite3`: faster, but needs cgo and a C compiler for every target.
- golang-migrate: similar to goose; goose's Go API and embed support are simpler.

## Consequences

- The pure-Go driver is slower than the cgo one; this is acceptable for a
  single-institution install and will be measured in load tests.
- Session state stays in memory (Redis optional later), so the database is not
  on the hot path of every proxied request.
