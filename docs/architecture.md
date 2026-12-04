# Architecture

## Stack
- Go 1.26 or newer (standard library first; the only direct outside module is the official MCP Go SDK, for `pq-check mcp`), `go test`, `go vet`. MIT license.
- Why: a spike on 2026-12-04 showed Go's `crypto/tls` reliably reports the negotiated key-exchange group (`X25519MLKEM768` versus `X25519`) with no OpenSSL dependency. Bun's TLS returned an empty value for hybrid groups, and the system OpenSSL 3.0 can't offer ML-KEM at all. Go also builds one static binary per platform.
- Go version: `go.mod` sets the minimum, 1.26, the first release with the hybrid ML-KEM group constants `tls.SecP256r1MLKEM768` and `tls.SecP384r1MLKEM1024`. CI installs that version from `go.mod`, so it tests the minimum. The owner's workspace `mise.toml` may pin a newer one.

## How it runs
- Install dependencies: `go mod download`
- Run: `go run ./cmd/pq-check <domain> [more domains] [--file domains.txt] [--format table|json|md] [--fail-on-classical]`
- Build: `go build -o dist/ ./cmd/pq-check`.
- What `--version` prints depends on the build:
  - Release build: `go build -ldflags "-X main.version=vX.Y.Z" ./cmd/pq-check` prints `vX.Y.Z`. The `-X` value always wins.
  - `go install github.com/sslab-seth/pq-check/cmd/pq-check@vX.Y.Z` (or `@latest`) prints the module version Go recorded: `vX.Y.Z`, or a pseudo-version such as `v0.0.0-20261204155058-39df2e941477` when no tag exists yet.
  - Local build: `go build -o dist/ ./cmd/pq-check` in a git checkout prints a pseudo-version for the commit, with `+dirty` when there are uncommitted changes. It prints `0.0.0-dev` when Go records no version, for example outside a git checkout or with `-buildvcs=false`.
- Test everything: `go vet ./... && go test ./...`. CI runs exactly this on Linux and Windows.
- The bet's command: `go run ./cmd/stats`
- No server and no health endpoint. `pq-check mcp` runs an MCP server over stdio for AI assistants (Phase 4): stdout carries only the protocol, messages go to stderr, and it exits 0 when the client disconnects.

## Shape
- `cmd/pq-check/`: the CLI entry. Parses arguments, reads the domain list, runs the probe on it through the runner, hands results to a reporter, sets the exit code.
- `internal/probe/`: one TLS handshake to `<domain>:443` with SNI, a timeout, and the default client key-share preferences (which offer hybrid ML-KEM). Returns a result: domain, status (`pq`, `classical`, `error`), group name, TLS version, certificate signature algorithm, error reason. "pq" means the negotiated group is a hybrid ML-KEM group; the list of such groups lives in one place in this package.
- `internal/report/`: formats results as a table, JSON or Markdown. The JSON fields are the contract that Phase 4's MCP tools also return.
- `internal/runner/` (Phase 2): bounded concurrency (default 10 at once), one result per domain, order preserved.
- `internal/mcp/` (Phase 4): the MCP server exposing `check_domain` and `check_domains`. Each tool runs the probe through a `runner.CheckFunc`: `check_domain` returns one `probe.Result`, the `--format json` record, and `check_domains` (1 to 100 domains per call, `mcp.MaxDomains`) runs its list through `runner.Run` and returns `report.Results`, the `--format json` document itself. Calls can arrive at once, so all of the server's checks share one bound of `runner.DefaultLimit` handshakes in flight. Built on the official Go SDK, `github.com/modelcontextprotocol/go-sdk`, the project's only direct outside module.
- `cmd/stats/`: the bet's command. Reads GitHub's traffic and stargazer counts for `sslab-seth/pq-check`, merges the daily counts into a history file, and prints the bet's line.
- Tests are `*_test.go` beside the code. Probe tests start local TLS servers (via `httptest` or `tls.Listen` on 127.0.0.1) restricted to a hybrid ML-KEM group or to a classical group, plus a closed port for errors.

## Data
- **Result:** the per-domain record above. No storage; results go to stdout.
- **Traffic history** (stats only): one entry per day with unique visitors and unique cloners, plus the latest star count, in `data/traffic-history.json`. Local, never committed. Each run merges by date, so a day is never counted twice.

## Boundaries
- The stats command reads `GITHUB_TOKEN` (needs push access to the repository for the traffic API). Without it, it prints zeros and how to set it. The tool itself needs no secrets.
- Network: only TLS handshakes to the domains the user named, and (stats only) the GitHub API. No telemetry.
- Errors per domain (DNS, refused, timeout, handshake failure) become `error` results with a reason; they never abort the run.
- Releases: `.github/workflows/release.yml` cross-compiles linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64 with plain `go build`, packages each (tar.gz, zip for Windows) with a `checksums.txt` of SHA-256 sums, and on a `v*` tag attaches them to a GitHub release for that tag. Pull requests run the same build with version `v0.0.0-dryrun` and publish nothing.

## Decisions deferred
- Whether to also report the server's group preference by offering only classical groups in a second handshake. Out of v0.1 (one handshake per domain).
