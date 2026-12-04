// Command pq-check reports whether a domain negotiates post-quantum (hybrid
// ML-KEM) TLS key exchange. It performs one TLS handshake to <domain>:443 and
// prints one line: the domain, the result (pq, classical or error), the
// negotiated group and the TLS version, or why the check failed.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sslab-seth/pq-check/internal/probe"
)

const version = "0.0.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, func(ctx context.Context, domain string) probe.Result {
		return probe.Check(ctx, domain, probe.Options{})
	}))
}

// run is the testable entry point: it checks the domain with check and returns
// the process exit code. A result of any status exits 0.
func run(args []string, out io.Writer, check func(ctx context.Context, domain string) probe.Result) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintf(out, "pq-check %s\n", version)
		return 0
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(out, "usage: pq-check <domain>")
		return 2
	}
	fmt.Fprintln(out, formatLine(check(context.Background(), args[0])))
	return 0
}

// formatLine renders a result as one tab-separated line:
// domain, status, group, version, and for an error, "-" placeholders and the reason.
func formatLine(r probe.Result) string {
	if r.Status == probe.StatusError {
		return strings.Join([]string{r.Domain, string(r.Status), "-", "-", r.Reason}, "\t")
	}
	return strings.Join([]string{r.Domain, string(r.Status), r.Group, r.Version}, "\t")
}
