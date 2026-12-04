# Engineering

- **One command checks everything:** `go vet ./... && go test ./...` runs vet and every test. Every change keeps it green.
- **Tests:** every behavior change comes with a test that fails without it. Tests are `*_test.go` beside the code, table-driven where it helps.
- **Offline tests only:** no test touches the network. Probe tests use local TLS servers on 127.0.0.1 with fixed group preferences; the stats command's GitHub calls go through an interface with a fake.
- **Honest results:** a domain is `pq` only when the negotiated group is in the package's hybrid ML-KEM list. Unknown or missing values are `error` or `unknown`, never assumed.
- **Polite network use:** every handshake has a timeout (default 10 seconds); concurrency is bounded (default 10); at most one retry. New network behavior needs a test that shows the limit holds.
- **Runs everywhere:** the tool and its tests work on Linux, macOS and Windows, and CI runs the checks on Linux and Windows. Use `filepath` for paths; no shell scripts in the tool.
- **Dependencies:** standard library first. Add a module only when it removes real work, and say why in the pull request.
- **Data:** never commit `data/` or `dist/`.
- **Failures are never silent:** a domain that fails becomes an `error` result with a reason; bad input (an unreadable file, no domains) prints a clear message and exits non-zero.
- **Output is a contract:** JSON field names don't change once released; additions only.
- **Docs:** README and user-facing text contain no em dashes, and never claim the tool proves security, compliance or readiness.
- **Small changes:** one outcome per pull request.
