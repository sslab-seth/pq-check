package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/sslab-seth/pq-check/internal/probe"
)

func noCheck(t *testing.T) func(context.Context, string) probe.Result {
	return func(context.Context, string) probe.Result {
		t.Fatal("check was called")
		return probe.Result{}
	}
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
	tests := []struct {
		name   string
		result probe.Result
		want   string
	}{
		{"pq", probe.Result{Domain: "example.com", Status: probe.StatusPQ, Group: "X25519MLKEM768", Version: "TLS 1.3"},
			"example.com\tpq\tX25519MLKEM768\tTLS 1.3\n"},
		{"classical", probe.Result{Domain: "example.com", Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.3"},
			"example.com\tclassical\tX25519\tTLS 1.3\n"},
		{"error", probe.Result{Domain: "example.com", Status: probe.StatusError, Reason: "timed out after 10s"},
			"example.com\terror\t-\t-\ttimed out after 10s\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			var checked string
			code := run([]string{"example.com"}, &out, func(_ context.Context, domain string) probe.Result {
				checked = domain
				return tt.result
			})
			if code != 0 {
				t.Fatalf("exit code = %d, want 0", code)
			}
			if checked != "example.com" {
				t.Fatalf("checked %q, want %q", checked, "example.com")
			}
			if out.String() != tt.want {
				t.Fatalf("output = %q, want %q", out.String(), tt.want)
			}
		})
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"a.com", "b.com"}, {"--format"}} {
		var out bytes.Buffer
		if code := run(args, &out, noCheck(t)); code != 2 {
			t.Fatalf("run(%q) exit code = %d, want 2", args, code)
		}
		if !strings.HasPrefix(out.String(), "usage: pq-check <domain>") {
			t.Fatalf("run(%q) output = %q, want usage", args, out.String())
		}
	}
}
