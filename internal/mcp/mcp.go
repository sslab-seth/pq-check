// Package mcp is the Model Context Protocol server behind `pq-check mcp`. Its
// check_domain tool runs one check and returns one probe.Result, the same
// record --format json prints for a domain; its check_domains tool checks a
// list and returns report.Results, the same document --format json prints.
package mcp

import (
	"context"
	"fmt"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/report"
	"github.com/sslab-seth/pq-check/internal/runner"
)

// MaxDomains is the most domains one check_domains call accepts (the owner's
// decision on #25), so an assistant checks only the domains the user names,
// and politely. It is the only place that number lives.
const MaxDomains = 100

type checkDomainInput struct {
	Domain string `json:"domain" jsonschema:"the domain to check, e.g. example.com; a pasted URL such as https://example.com/path is reduced to its host"`
}

type checkDomainsInput struct {
	Domains []string `json:"domains" jsonschema:"the domains to check, as check_domain takes them; pasted URLs are reduced to their host"`
}

const checkDomainDescription = "Does one TLS handshake to <domain>:443 and reports whether the negotiated key exchange is hybrid post-quantum (ML-KEM). " +
	"Returns the domain, the result (pq, classical or error), the negotiated group, the TLS version, " +
	"the certificate's signature algorithm, and the reason when the check failed."

var checkDomainsDescription = fmt.Sprintf("Checks each domain as check_domain does, at most %d handshakes at a time, and accepts 1 to %d domains per call. "+
	`Returns {"results": [...]} with one entry per domain in the order given, each with the same fields as check_domain.`,
	runner.DefaultLimit, MaxDomains)

// NewServer returns a server that reports version and exposes check_domain
// and check_domains, which answer with check. The caller chooses the transport
// and runs it.
//
// A client may send many tool calls at once, and the SDK handles them
// concurrently, so every check the server runs, from either tool, shares one
// bound of runner.DefaultLimit handshakes in flight.
func NewServer(version string, check runner.CheckFunc) *sdk.Server {
	check = limit(check, runner.DefaultLimit)
	s := sdk.NewServer(&sdk.Implementation{Name: "pq-check", Version: version}, nil)
	sdk.AddTool(s, &sdk.Tool{Name: "check_domain", Description: checkDomainDescription},
		func(ctx context.Context, _ *sdk.CallToolRequest, in checkDomainInput) (*sdk.CallToolResult, probe.Result, error) {
			// A failed check is an error result, as in the CLI, not a tool error.
			return nil, check(ctx, in.Domain), nil
		})
	sdk.AddTool(s, &sdk.Tool{Name: "check_domains", Description: checkDomainsDescription},
		func(ctx context.Context, _ *sdk.CallToolRequest, in checkDomainsInput) (*sdk.CallToolResult, report.Results, error) {
			if n := len(in.Domains); n < 1 || n > MaxDomains {
				// The SDK turns a returned error into a tool error with this text.
				return nil, report.Results{}, fmt.Errorf("check_domains accepts 1 to %d domains per call; got %d", MaxDomains, n)
			}
			return nil, report.Results{Results: runner.Run(ctx, in.Domains, runner.DefaultLimit, check)}, nil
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
