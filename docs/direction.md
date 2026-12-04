# Direction

pq-check is a small command-line tool that tells developers and operators whether their domains negotiate post-quantum (hybrid ML-KEM) TLS key exchange, for one domain or a list, in a form people and CI can read. It is a public, MIT-licensed portfolio project, not a product or a service.

## It is
- A measurement tool: one TLS handshake per domain, reporting the negotiated group, TLS version and certificate signature algorithm.
- Bulk and scriptable: a list of domains in one run, as a table, JSON or Markdown, with an opt-in failing exit code for CI.
- Honest: it reports what it measured and documents its limits.
- Optionally reachable from an AI assistant through an MCP server (Phase 4).

## It is not
- A security audit, a compliance verdict, or a "post-quantum readiness" score or service.
- A certificate judge. Signature algorithms are informational only.
- A scanner that finds targets: no discovery, ranges or crawling. Only domains the user names.
- A checker for SSH, VPN, mail or anything other than TLS in v0.1.
- A web app or GUI.
- Anything with telemetry, accounts or network calls beyond the handshakes the user asked for.

## Principles
- Measured beats claimed. If the tool can't tell, it says `error` or "unknown", never a guess.
- Polite by default: limited concurrency, a timeout on every handshake, no retries beyond one.
- Small and shipped beats complete. The spec time-boxes v0.1 to about 6 hours; cut scope, not quality.
- Tests never touch the network.

## Current release
See `docs/PRD.md`.
