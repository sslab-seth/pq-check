package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
	var out bytes.Buffer
	if code := run([]string{"--version"}, &out, noCheck(t)); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.HasPrefix(out.String(), "pq-check ") {
		t.Fatalf("output = %q, want it to start with %q", out.String(), "pq-check ")
	}
}

func TestOneDomain(t *testing.T) {
	result := probe.Result{Domain: "example.com", Status: probe.StatusPQ, Group: "X25519MLKEM768", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"}
	want := "" +
		"DOMAIN       RESULT  GROUP           TLS VERSION  CERT SIGNATURE  REASON\n" +
		"example.com  pq      X25519MLKEM768  TLS 1.3      SHA256-RSA      -\n"
	var out bytes.Buffer
	var checked string
	code := run([]string{"example.com"}, &out, func(_ context.Context, domain string) probe.Result {
		checked = domain
		return result
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if checked != "example.com" {
		t.Fatalf("checked %q, want %q", checked, "example.com")
	}
	if out.String() != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestManyArgsAndFile(t *testing.T) {
	path := writeFile(t, "\n# a comment\n  c.example.com  \n\n   \n  # indented comment\nd.example.com\n")
	var mu sync.Mutex
	var checked []string
	var out bytes.Buffer
	code := run([]string{"a.example.com", "--file", path, "b.example.com"}, &out, func(_ context.Context, domain string) probe.Result {
		mu.Lock()
		checked = append(checked, domain)
		mu.Unlock()
		return probe.Result{Domain: domain, Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"}
	})
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; output:\n%s", code, out.String())
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	slices.Sort(checked)
	if !slices.Equal(checked, want) {
		t.Fatalf("checked %q, want %q", checked, want)
	}
	var rows []probe.Result
	for _, d := range want {
		rows = append(rows, probe.Result{Domain: d, Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"})
	}
	if out.String() != table(t, rows...) {
		t.Fatalf("output:\n%s\nwant arguments first, then the file, in order:\n%s", out.String(), table(t, rows...))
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
		{"unknown flag", []string{"--format"}, usage},
		{"file without a path", []string{"a.com", "--file"}, usage},
		{"unreadable file", []string{"--file", missing}, missing},
		{"file with no domains", []string{"--file", empty}, "no domains in " + empty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(tt.args, &out, noCheck(t)); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Fatalf("output = %q, want it to mention %q", out.String(), tt.want)
			}
		})
	}
}

// TestHundredDomainsLocal checks a file of 100 domains end to end with real
// handshakes against a local TLS server, one of them routed to a closed port.
// httptest's certificate covers *.example.com, so each name is distinct and
// still verifies.
func TestHundredDomainsLocal(t *testing.T) {
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()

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
	if code := run([]string{"--file", path}, &out, check); code != 0 {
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
