# pq-check

A small Go command-line tool that reports whether domains negotiate post-quantum (hybrid ML-KEM) TLS key exchange.

- What we're building and why: `PRD.md`
- What's in and out of scope: `direction.md`
- Stack, how it runs, and the shape: `architecture.md`
- Conventions every change follows: `engineering.md`

Quick commands:
- `go mod download` then `go run ./cmd/pq-check example.com`
- `go vet ./... && go test ./...` must pass before any pull request.
- `go run ./cmd/stats` prints the bet's signal.
