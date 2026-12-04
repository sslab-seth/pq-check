// Package mcp is the Model Context Protocol server behind `pq-check mcp`. Its
// check_domain tool runs one check and returns one probe.Result, the same
// record --format json prints for a domain.
package mcp

import (
	"context"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/runner"
)

type checkDomainInput struct {
	Domain string `json:"domain" jsonschema:"the domain to check, e.g. example.com; a pasted URL such as https://example.com/path is reduced to its host"`
}

const checkDomainDescription = "Does one TLS handshake to <domain>:443 and reports whether the negotiated key exchange is hybrid post-quantum (ML-KEM). " +
	"Returns the domain, the result (pq, classical or error), the negotiated group, the TLS version, " +
	"the certificate's signature algorithm, and the reason when the check failed."

// NewServer returns a server that reports version and exposes check_domain,
// which answers with check. The caller chooses the transport and runs it.
//
// A client may send many tool calls at once, and the SDK handles them
// concurrently, so every check the server runs shares one bound of
// runner.DefaultLimit handshakes in flight.
func NewServer(version string, check runner.CheckFunc) *sdk.Server {
	check = limit(check, runner.DefaultLimit)
	s := sdk.NewServer(&sdk.Implementation{Name: "pq-check", Version: version}, nil)
	sdk.AddTool(s, &sdk.Tool{Name: "check_domain", Description: checkDomainDescription},
		func(ctx context.Context, _ *sdk.CallToolRequest, in checkDomainInput) (*sdk.CallToolResult, probe.Result, error) {
			// A failed check is an error result, as in the CLI, not a tool error.
			return nil, check(ctx, in.Domain), nil
		})
	return s
}

// limit returns a CheckFunc that runs check at most n at a time across all its
// callers.
func limit(check runner.CheckFunc, n int) runner.CheckFunc {
	sem := make(chan struct{}, n)
	return func(ctx context.Context, domain string) probe.Result {
		sem <- struct{}{}
		defer func() { <-sem }()
		return check(ctx, domain)
	}
}
