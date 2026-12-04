// Command pq-check reports whether domains negotiate post-quantum (hybrid
// ML-KEM) TLS key exchange. It takes domains as arguments and/or from a file
// (--file, one per line), performs one TLS handshake to <domain>:443 for each,
// at most runner.DefaultLimit at a time, and prints one entry per domain in
// input order as a table, JSON or Markdown (--format; table is the default):
// the domain, the result (pq, classical or error), the negotiated group, the
// TLS version, the certificate's signature algorithm, or why the check failed.
// With --fail-on-classical it exits 1 when any domain is classical or error,
// after printing the full output. --help lists the flags and --version prints
// the version; both exit 0 unless writing them fails.
//
// pq-check mcp instead serves the same check to AI assistants as a Model
// Context Protocol server over stdin and stdout (see serveMCP).
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"text/tabwriter"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	pqmcp "github.com/sslab-seth/pq-check/internal/mcp"
	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/report"
	"github.com/sslab-seth/pq-check/internal/runner"
)

// version is set at link time by release builds with
// -ldflags "-X main.version=<tag>". Leave it empty by default: chooseVersion
// reads "" as "no -X given", so a default here would hide the build-info
// version. --version prints currentVersion.
var version string

// devVersion is what --version prints when nothing names a version.
const devVersion = "0.0.0-dev"

// chooseVersion picks what --version prints: the link-time value when a
// release build set one, else the module version the Go toolchain recorded
// (go install @version, or a pseudo-version for a build in a git checkout),
// else devVersion.
func chooseVersion(linked, module string) string {
	if linked != "" {
		return linked
	}
	if module != "" && module != "(devel)" {
		return module
	}
	return devVersion
}

// currentVersion is chooseVersion applied to this binary's link-time value and
// build info.
func currentVersion() string {
	var module string
	if bi, ok := debug.ReadBuildInfo(); ok {
		module = bi.Main.Version
	}
	return chooseVersion(version, module)
}

const usage = "usage: pq-check <domain>... [--file <path>]... [--format table|json|md] [--fail-on-classical]"

// unknownFlagPrefix is how Go's flag package starts the error for a flag that
// is not defined ($GOROOT/src/flag/flag.go, parseOne); the flag's name follows.
// TestUnknownFlag fails if the text changes.
const unknownFlagPrefix = "flag provided but not defined: -"

// defaultCheck is the check both modes run: one handshake to <domain>:443
// with probe's defaults.
func defaultCheck(ctx context.Context, domain string) probe.Result {
	return probe.Check(ctx, domain, probe.Options{})
}

func main() {
	os.Exit(start(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultCheck))
}

// start is the testable entry point: it picks the mode from args, runs it with
// check and returns the process exit code. "mcp" as the first argument serves
// MCP (serveMCP); anything else is the CLI (run).
func start(args []string, stdin io.ReadCloser, stdout io.WriteCloser, stderr io.Writer, check runner.CheckFunc) int {
	if len(args) > 0 && args[0] == "mcp" {
		return serveMCP(args[1:], stdin, stdout, stderr, check)
	}
	return run(args, stdout, stderr, check)
}

// serveMCP runs the MCP server over stdin and stdout until the client
// disconnects, answering tool calls with check. Only the protocol is written
// to stdout; messages go to stderr. It exits 0 when the client disconnects, 2
// when given any argument, and 3 when the connection fails.
func serveMCP(args []string, stdin io.ReadCloser, stdout io.WriteCloser, stderr io.Writer, check runner.CheckFunc) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "pq-check: mcp takes no arguments")
		return 2
	}
	err := pqmcp.NewServer(currentVersion(), check).Run(context.Background(), &sdk.IOTransport{Reader: stdin, Writer: stdout})
	if err != nil {
		fmt.Fprintf(stderr, "pq-check: mcp: %v\n", err)
		return 3
	}
	return 0
}

// run is the CLI mode: it checks the domains named by args with
// check and returns the process exit code. Results exit 0, or 1 with
// --fail-on-classical when any result is not pq; bad input (unknown flag or
// format, unreadable file, no domains) exits 2; a failure to write the output
// (results, --help or --version) exits 3. --help and --version otherwise exit
// 0. Results, --help and --version go to stdout; the usage line and every
// message about a failure go to stderr.
func run(args []string, stdout, stderr io.Writer, check runner.CheckFunc) int {
	// finish returns code, unless writing stdout failed: that exits 3 whatever
	// code would have followed.
	finish := func(writeErr error, code int) int {
		if writeErr != nil {
			fmt.Fprintf(stderr, "pq-check: %v\n", writeErr)
			return 3
		}
		return code
	}
	fs := flag.NewFlagSet("pq-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var files []string
	fs.Func("file", "read domains from `path`, one per line; may be repeated", func(path string) error {
		files = append(files, path)
		return nil
	})
	format := fs.String("format", report.DefaultFormat, "output `format`: table, json or md (default "+report.DefaultFormat+")")
	failOnClassical := fs.Bool("fail-on-classical", false, "exit 1 when any domain is classical or error")
	showVersion := fs.Bool("version", false, "print the version and exit")
	// flag stops at the first non-flag argument, so parse again after each
	// domain to allow flags after domains.
	var domains []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return finish(printHelp(stdout, fs), 0)
			}
			if name, ok := strings.CutPrefix(err.Error(), unknownFlagPrefix); ok {
				fmt.Fprintf(stderr, "pq-check: unknown flag: --%s\n", name)
			}
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		domains = append(domains, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *showVersion {
		_, writeErr := fmt.Fprintf(stdout, "pq-check %s\n", currentVersion())
		return finish(writeErr, 0)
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
	code := 0
	if *failOnClassical {
		for _, r := range results {
			if r.Status != probe.StatusPQ {
				code = 1
				break
			}
		}
	}
	return finish(write(stdout, results), code)
}

// printHelp writes the usage line and one line per flag registered on fs, in a
// single write whose error it returns.
func printHelp(w io.Writer, fs *flag.FlagSet) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s\n\nReports whether each domain negotiates post-quantum (hybrid ML-KEM) TLS key exchange.\npq-check mcp serves the check to AI assistants over stdio (Model Context Protocol).\n\nflags:\n", usage)
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fs.VisitAll(func(f *flag.Flag) {
		value, desc := flag.UnquoteUsage(f)
		if value != "" {
			value = " " + value
		}
		fmt.Fprintf(tw, "  --%s%s\t%s\n", f.Name, value, desc)
	})
	tw.Flush()
	_, err := w.Write(buf.Bytes())
	return err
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
