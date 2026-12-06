# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-06

## Context

The development brief asks that every decision it leaves open is recorded, so
the product owner and later developers can see why the system is built the way
it is.

## Decision

Record decisions as short Markdown ADRs in `docs/decisions/`, named
`NNNN-short-title.md`, with the sections Context, Decision, Options considered
and Consequences. A pull request that makes an architectural decision adds or
updates an ADR in the same pull request.

## Consequences

- Decisions are reviewed alongside the code that implements them.
- A changed decision gets a new ADR; old ADRs stay as history.
