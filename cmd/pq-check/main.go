// Command pq-check reports whether domains negotiate post-quantum (hybrid
// ML-KEM) TLS key exchange. It takes domains as arguments and/or from a file
// (--file, one per line), performs one TLS handshake to <domain>:443 for each,
// at most runner.DefaultLimit at a time, and prints one entry per domain in
// input order as a table, JSON or Markdown (--format; table is the default):
// the domain, the result (pq, classical or error), the negotiated group, the
// TLS version, the certificate's signature algorithm, or why the check failed.
// With --fail-on-classical it exits 1 when any domain is classical or error,
// after printing the full output.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/report"
	"github.com/sslab-seth/pq-check/internal/runner"
)

const version = "0.0.0-dev"

const usage = "usage: pq-check <domain>... [--file <path>]... [--format table|json|md] [--fail-on-classical]"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, func(ctx context.Context, domain string) probe.Result {
		return probe.Check(ctx, domain, probe.Options{})
	}))
}

// run is the testable entry point: it checks the domains named by args with
// check and returns the process exit code. Results exit 0, or 1 with
// --fail-on-classical when any result is not pq; a write failure exits 1; bad
// input (unknown flag or format, unreadable file, no domains) exits 2. Results
// and --version go to stdout; the usage line and every message go to stderr.
func run(args []string, stdout, stderr io.Writer, check runner.CheckFunc) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintf(stdout, "pq-check %s\n", version)
		return 0
	}

	fs := flag.NewFlagSet("pq-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var files []string
	fs.Func("file", "read domains from `path`, one per line; may be repeated", func(path string) error {
		files = append(files, path)
		return nil
	})
	format := fs.String("format", report.DefaultFormat, "output `format`")
	failOnClassical := fs.Bool("fail-on-classical", false, "exit 1 when any domain is not pq")
	// flag stops at the first non-flag argument, so parse again after each
	// domain to allow flags after domains.
	var domains []string
	for {
		if err := fs.Parse(args); err != nil {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		domains = append(domains, fs.Arg(0))
		args = fs.Args()[1:]
	}

	write, err := report.Lookup(*format)
	if err != nil {
		fmt.Fprintf(stderr, "pq-check: %v\n", err)
		return 2
	}

	for _, file := range files {
		fromFile, err := readDomains(file)
		if err != nil {
			fmt.Fprintf(stderr, "pq-check: %v\n", err)
			return 2
		}
		if len(fromFile) == 0 {
			fmt.Fprintf(stderr, "pq-check: no domains in %s\n", file)
			return 2
		}
		domains = append(domains, fromFile...)
	}
	if len(domains) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}

	results := runner.Run(context.Background(), domains, runner.DefaultLimit, check)
	if err := write(stdout, results); err != nil {
		fmt.Fprintf(stderr, "pq-check: %v\n", err)
		return 1
	}
	if *failOnClassical {
		for _, r := range results {
			if r.Status != probe.StatusPQ {
				return 1
			}
		}
	}
	return 0
}

// readDomains reads one domain per line from path. Surrounding whitespace and a
// byte order mark are trimmed; blank lines and lines starting with # are ignored.
func readDomains(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var domains []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		// Files saved by some Windows tools start with a byte order mark.
		line := strings.TrimSpace(strings.TrimPrefix(s.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains = append(domains, line)
	}
	return domains, s.Err()
}
