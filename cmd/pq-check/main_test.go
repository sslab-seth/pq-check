package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/report"
)

func noCheck(t *testing.T) func(context.Context, string) probe.Result {
	return func(context.Context, string) probe.Result {
		t.Error("check was called")
		return probe.Result{}
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func table(t *testing.T, results ...probe.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := report.Table(&b, results); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestVersion(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"a.com", "--version"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(args, &out, &errOut, noCheck(t)); code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if errOut.Len() != 0 {
				t.Fatalf("stderr = %q, want it empty", errOut.String())
			}
			if want := "pq-check " + currentVersion() + "\n"; out.String() != want {
				t.Fatalf("output = %q, want %q", out.String(), want)
			}
		})
	}
}

func TestChooseVersion(t *testing.T) {
	for _, c := range []struct{ linked, module, want string }{
		{"v9.9.9", "v0.1.0", "v9.9.9"},
		{"v9.9.9", "", "v9.9.9"},
		{"", "v0.1.0", "v0.1.0"},
		{"", "v0.0.0-20261204155058-39df2e941477", "v0.0.0-20261204155058-39df2e941477"},
		{"", "(devel)", "0.0.0-dev"},
		{"", "", "0.0.0-dev"},
	} {
		if got := chooseVersion(c.linked, c.module); got != c.want {
			t.Errorf("chooseVersion(%q, %q) = %q, want %q", c.linked, c.module, got, c.want)
		}
	}
}

// TestVersionSetAtBuildTime builds the command the way a release does and
// checks that --version prints the version given at link time.
func TestVersionSetAtBuildTime(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not found")
	}
	bin := filepath.Join(t.TempDir(), "pq-check")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command(gobin, "build", "-o", bin, "-ldflags", "-X main.version=v9.9.9-test", ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "--version").Output()
	if err != nil {
		t.Fatalf("%s --version: %v", bin, err)
	}
	if want := "pq-check v9.9.9-test\n"; string(out) != want {
		t.Fatalf("output = %q, want %q", out, want)
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"a.com", "--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(args, &out, &errOut, noCheck(t)); code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if errOut.Len() != 0 {
				t.Fatalf("stderr = %q, want it empty", errOut.String())
			}
			for _, want := range []string{usage, "pq-check mcp", "--file", "--format", "--fail-on-classical", "--version"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("output:\n%s\nwant it to mention %q", out.String(), want)
				}
			}
		})
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

// TestWriteFailure checks that a failure to write the output exits 3, even
// when --fail-on-classical would otherwise exit 1.
func TestWriteFailure(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		status probe.Status
	}{
		{"table", []string{"a.com"}, probe.StatusPQ},
		{"classical with flag", []string{"--fail-on-classical", "a.com"}, probe.StatusClassical},
		{"json", []string{"--format", "json", "a.com"}, probe.StatusPQ},
		{"help", []string{"--help"}, probe.StatusPQ},
		{"version", []string{"--version"}, probe.StatusPQ},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			check := func(_ context.Context, domain string) probe.Result {
				return probe.Result{Domain: domain, Status: tt.status}
			}
			var errOut bytes.Buffer
			if code := run(tt.args, failWriter{}, &errOut, check); code != 3 {
				t.Fatalf("exit code = %d, want 3", code)
			}
			if !strings.Contains(errOut.String(), "write failed") {
				t.Fatalf("stderr = %q, want it to mention %q", errOut.String(), "write failed")
			}
		})
	}
}

func TestManyArgsAndFile(t *testing.T) {
	first := writeFile(t, "\n# a comment\n  c.example.com  \n\n   \n  # indented comment\nd.example.com\n")
	// Saved by a Windows editor: a byte order mark and CRLF line endings.
	second := writeFile(t, "\uFEFF# list\r\ne.example.com\r\n")
	var mu sync.Mutex
	var checked []string
	var out bytes.Buffer
	code := run([]string{"a.example.com", "--file", first, "b.example.com", "--file", second}, &out, io.Discard, func(_ context.Context, domain string) probe.Result {
		mu.Lock()
		checked = append(checked, domain)
		mu.Unlock()
		return probe.Result{Domain: domain, Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"}
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; output:\n%s", code, out.String())
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	slices.Sort(checked)
	if !slices.Equal(checked, want) {
		t.Fatalf("checked %q, want %q", checked, want)
	}
	var rows []probe.Result
	for _, d := range want {
		rows = append(rows, probe.Result{Domain: d, Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"})
	}
	if out.String() != table(t, rows...) {
		t.Fatalf("output:\n%s\nwant arguments first, then each file, in order:\n%s", out.String(), table(t, rows...))
	}
}

func TestBadInput(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	empty := writeFile(t, "\n# only a comment\n\n")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no arguments", nil, usage},
		{"format without a value", []string{"a.com", "--format"}, usage},
		{"unknown format", []string{"--format", "xml", "a.com"}, `unknown format "xml" (want table, json or md)`},
		{"file without a path", []string{"a.com", "--file"}, usage},
		{"unreadable file", []string{"--file", missing}, missing},
		{"file with no domains", []string{"--file", empty}, "no domains in " + empty},
		{"no domains with flag", []string{"--fail-on-classical"}, usage},
		{"unreadable file with flag", []string{"--fail-on-classical", "--file", missing}, missing},
		{"file with no domains with flag", []string{"--file", empty, "--fail-on-classical"}, "no domains in " + empty},
		{"unreadable file after a domain", []string{"a.com", "--file", missing}, missing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tt.args, &out, &errOut, noCheck(t)); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if !strings.Contains(errOut.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to mention %q", errOut.String(), tt.want)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want it empty", out.String())
			}
		})
	}
}

// TestUnknownFlag checks the whole stderr for an unknown flag: the flag named,
// then the usage line. It also pins unknownFlagPrefix to Go's flag message.
func TestUnknownFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"a.com", "--bogus"}, &out, &errOut, noCheck(t)); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if want := "pq-check: unknown flag: --bogus\n" + usage + "\n"; errOut.String() != want {
		t.Fatalf("stderr = %q, want %q", errOut.String(), want)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want it empty", out.String())
	}
}

// tlsServer starts a local TLS server that allows only curve for key exchange.
// httptest's certificate covers *.example.com.
func tlsServer(t *testing.T, curve tls.CurveID) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{curve}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// closedAddr returns a 127.0.0.1 address where nothing is listening.
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// TestHundredDomainsLocal checks a file of 100 domains end to end with real
// handshakes against a local TLS server, one of them routed to a closed port.
// httptest's certificate covers *.example.com, so each name is distinct and
// still verifies.
func TestHundredDomainsLocal(t *testing.T) {
	s := tlsServer(t, tls.X25519MLKEM768)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	closed := closedAddr(t)

	const failing = "d042.example.com"
	var domains []string
	for i := range 100 {
		domains = append(domains, fmt.Sprintf("d%03d.example.com", i))
	}
	path := writeFile(t, strings.Join(domains, "\n")+"\n")

	var mu sync.Mutex
	var inFlight, peak int
	check := func(ctx context.Context, domain string) probe.Result {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		defer func() { mu.Lock(); inFlight--; mu.Unlock() }()

		addr := s.Listener.Addr().String()
		if domain == failing {
			addr = closed
		}
		return probe.Check(ctx, domain, probe.Options{Addr: addr, RootCAs: roots, Timeout: 2 * time.Second})
	}

	var out bytes.Buffer
	if code := run([]string{"--file", path}, &out, io.Discard, check); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if peak > 10 {
		t.Fatalf("peak handshakes in flight = %d, want at most 10", peak)
	}

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 101 || !strings.HasPrefix(lines[0], "DOMAIN") {
		t.Fatalf("got %d lines, want a header and 100 rows:\n%s", len(lines), out.String())
	}
	for i, line := range lines[1:] {
		f := strings.Fields(line)
		if f[0] != domains[i] {
			t.Fatalf("row %d is %q, want %q (input order)", i, f[0], domains[i])
		}
		if domains[i] == failing {
			if f[1] != "error" || len(f) < 6 || f[5] == "-" {
				t.Fatalf("row %q, want an error with a reason", line)
			}
			continue
		}
		if want := []string{domains[i], "pq", "X25519MLKEM768", "TLS", "1.3", "SHA256-RSA", "-"}; !slices.Equal(f, want) {
			t.Fatalf("row %q, want fields %q", line, want)
		}
	}
}

func TestFormats(t *testing.T) {
	domains := []string{"pq.example.com", "classical.example.com", "down.example.com"}
	results := map[string]probe.Result{
		"pq.example.com":        {Domain: "pq.example.com", Status: probe.StatusPQ, Group: "X25519MLKEM768", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"},
		"classical.example.com": {Domain: "classical.example.com", Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.2", SignatureAlgorithm: "ECDSA-SHA384"},
		"down.example.com":      {Domain: "down.example.com", Status: probe.StatusError, Reason: "timed out after 10s"},
	}
	check := func(_ context.Context, domain string) probe.Result { return results[domain] }
	var want []probe.Result
	for _, d := range domains {
		want = append(want, results[d])
	}
	tests := []struct {
		name   string
		args   []string
		writer report.Writer
	}{
		{"default", domains, report.Table},
		{"table", append([]string{"--format", "table"}, domains...), report.Table},
		{"json", append([]string{"--format", "json"}, domains...), report.JSON},
		{"json after domains", append(slices.Clone(domains), "--format", "json"), report.JSON},
		{"md between domains", []string{domains[0], "--format=md", domains[1], domains[2]}, report.Markdown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut, expected bytes.Buffer
			if code := run(tt.args, &out, &errOut, check); code != 0 {
				t.Fatalf("exit code = %d, want 0; output:\n%s", code, out.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("stderr = %q, want it empty", errOut.String())
			}
			if err := tt.writer(&expected, want); err != nil {
				t.Fatal(err)
			}
			if out.String() != expected.String() {
				t.Fatalf("output:\n%s\nwant:\n%s", out.String(), expected.String())
			}
		})
	}
}

// TestFailOnClassicalLocal checks exit codes with real handshakes against local
// TLS servers: one allowing only a hybrid ML-KEM group, one allowing only a
// classical group, and a closed port. Whatever the exit code, the full report
// is printed first.
func TestFailOnClassicalLocal(t *testing.T) {
	pq := tlsServer(t, tls.X25519MLKEM768)
	classical := tlsServer(t, tls.X25519)
	roots := x509.NewCertPool()
	roots.AddCert(pq.Certificate())
	roots.AddCert(classical.Certificate())
	addrs := map[string]string{
		"pq1.example.com":       pq.Listener.Addr().String(),
		"pq2.example.com":       pq.Listener.Addr().String(),
		"classical.example.com": classical.Listener.Addr().String(),
		"down.example.com":      closedAddr(t),
	}
	want := map[string]probe.Status{
		"pq1.example.com":       probe.StatusPQ,
		"pq2.example.com":       probe.StatusPQ,
		"classical.example.com": probe.StatusClassical,
		"down.example.com":      probe.StatusError,
	}
	check := func(ctx context.Context, domain string) probe.Result {
		return probe.Check(ctx, domain, probe.Options{Addr: addrs[domain], RootCAs: roots, Timeout: 2 * time.Second})
	}

	tests := []struct {
		name    string
		domains []string
		flag    bool // --fail-on-classical, placed after the domains
		code    int
	}{
		{"all pq, flag", []string{"pq1.example.com", "pq2.example.com"}, true, 0},
		{"pq and classical, flag", []string{"pq1.example.com", "classical.example.com"}, true, 1},
		{"pq and down, flag", []string{"pq1.example.com", "down.example.com"}, true, 1},
		{"mixed, no flag", []string{"pq1.example.com", "classical.example.com", "down.example.com"}, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"--format", "json"}, tt.domains...)
			if tt.flag {
				args = append(args, "--fail-on-classical")
			}
			var out bytes.Buffer
			if code := run(args, &out, io.Discard, check); code != tt.code {
				t.Fatalf("exit code = %d, want %d; output:\n%s", code, tt.code, out.String())
			}
			var got struct{ Results []probe.Result }
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("output is not JSON: %v\n%s", err, out.String())
			}
			if len(got.Results) != len(tt.domains) {
				t.Fatalf("got %d results, want %d:\n%s", len(got.Results), len(tt.domains), out.String())
			}
			for i, r := range got.Results {
				if r.Domain != tt.domains[i] || r.Status != want[r.Domain] {
					t.Fatalf("result %d is %s %s, want %s %s (input order)", i, r.Domain, r.Status, tt.domains[i], want[tt.domains[i]])
				}
				if r.Status == probe.StatusError && r.Reason == "" {
					t.Fatalf("result %d is an error with no reason", i)
				}
			}
		})
	}
}

// TestMCPMatchesJSON starts `pq-check mcp` through start over pipes, as a
// client on the other end of stdin and stdout would, and checks that
// check_domain and check_domains return the same fields and values as
// `pq-check --format json` for the same local TLS servers. The
// client parses every byte the server writes to stdout, so stdout carries only
// protocol.
func TestMCPMatchesJSON(t *testing.T) {
	pq := tlsServer(t, tls.X25519MLKEM768)
	classical := tlsServer(t, tls.X25519)
	roots := x509.NewCertPool()
	roots.AddCert(pq.Certificate())
	roots.AddCert(classical.Certificate())
	addrs := map[string]string{
		"pq.example.com":        pq.Listener.Addr().String(),
		"classical.example.com": classical.Listener.Addr().String(),
	}
	check := func(ctx context.Context, domain string) probe.Result {
		return probe.Check(ctx, domain, probe.Options{Addr: addrs[domain], RootCAs: roots, Timeout: 2 * time.Second})
	}

	ctx := context.Background()
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	var errOut bytes.Buffer
	code := make(chan int, 1)
	go func() { code <- start([]string{"mcp"}, stdinR, stdoutW, &errOut, check) }()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, &sdk.IOTransport{Reader: stdoutR, Writer: stdinW}, nil)
	if err != nil {
		t.Fatal(err)
	}

	for domain := range addrs {
		out := &closeBuffer{}
		if c := start([]string{"--format", "json", domain}, io.NopCloser(strings.NewReader("")), out, io.Discard, check); c != 0 {
			t.Fatalf("%s: --format json exit code = %d, want 0", domain, c)
		}
		var cli struct{ Results []map[string]any }
		if err := json.Unmarshal(out.Bytes(), &cli); err != nil {
			t.Fatal(err)
		}

		res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "check_domain", Arguments: map[string]any{"domain": domain}})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var tool map[string]any
		if err := json.Unmarshal(b, &tool); err != nil {
			t.Fatal(err)
		}
		if len(cli.Results) != 1 || !maps.Equal(tool, cli.Results[0]) {
			t.Fatalf("%s: check_domain = %v, want --format json's %v", domain, tool, cli.Results)
		}
	}

	domains := []string{"pq.example.com", "classical.example.com"}
	out := &closeBuffer{}
	if c := start(append([]string{"--format", "json"}, domains...), io.NopCloser(strings.NewReader("")), out, io.Discard, check); c != 0 {
		t.Fatalf("--format json exit code = %d, want 0", c)
	}
	var cli map[string][]map[string]any
	if err := json.Unmarshal(out.Bytes(), &cli); err != nil {
		t.Fatal(err)
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "check_domains", Arguments: map[string]any{"domains": domains}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var tool map[string][]map[string]any
	if err := json.Unmarshal(b, &tool); err != nil {
		t.Fatal(err)
	}
	if len(cli) != 1 || len(cli["results"]) != len(domains) || !maps.EqualFunc(tool, cli, func(a, b []map[string]any) bool {
		return slices.EqualFunc(a, b, maps.Equal)
	}) {
		t.Fatalf("check_domains = %s, want --format json's %s", b, out.Bytes())
	}

	if err := cs.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-code:
		if c != 0 {
			t.Fatalf("mcp exit code = %d, want 0; stderr: %q", c, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pq-check mcp did not return after the client disconnected")
	}
	if errOut.Len() != 0 {
		t.Fatalf("stderr = %q, want it empty", errOut.String())
	}
}

func TestMCPExtraArgs(t *testing.T) {
	for _, args := range [][]string{{"mcp", "example.com"}, {"mcp", "--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stdout := &closeBuffer{}
			var errOut bytes.Buffer
			if code := start(args, io.NopCloser(strings.NewReader("")), stdout, &errOut, noCheck(t)); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want it empty", stdout.String())
			}
			if want := "pq-check: mcp takes no arguments\n"; errOut.String() != want {
				t.Fatalf("stderr = %q, want %q", errOut.String(), want)
			}
		})
	}
}

type closeBuffer struct{ bytes.Buffer }

func (*closeBuffer) Close() error { return nil }
