package mcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/runner"
)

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

// connect runs NewServer(check) over in-memory transports and returns a
// connected client session.
func connect(t *testing.T, check func(context.Context, string) probe.Result) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverT, clientT := sdk.NewInMemoryTransports()
	ss, err := NewServer("v-test", check).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestListTools(t *testing.T) {
	cs := connect(t, func(context.Context, string) probe.Result {
		t.Error("check was called")
		return probe.Result{}
	})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) != 1 || res.Tools[0].Name != "check_domain" {
		t.Fatalf("tools = %v, want only check_domain", res.Tools)
	}
	tool := res.Tools[0]
	if tool.Description == "" {
		t.Fatal("check_domain has no description")
	}
	var schema struct {
		Type     string   `json:"type"`
		Required []string `json:"required"`
	}
	b, _ := json.Marshal(tool.InputSchema)
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatal(err)
	}
	if schema.Type != "object" || !slices.Equal(schema.Required, []string{"domain"}) {
		t.Fatalf("input schema = %s, want an object that requires domain", b)
	}
}

func TestCheckDomainLocal(t *testing.T) {
	pq := tlsServer(t, tls.X25519MLKEM768)
	classical := tlsServer(t, tls.X25519)
	roots := x509.NewCertPool()
	roots.AddCert(pq.Certificate())
	roots.AddCert(classical.Certificate())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()

	addrs := map[string]string{
		"pq.example.com":           pq.Listener.Addr().String(),
		"classical.example.com":    classical.Listener.Addr().String(),
		"https://example.com/path": pq.Listener.Addr().String(), // probe.Check reduces it to example.com
	}
	cs := connect(t, func(ctx context.Context, domain string) probe.Result {
		addr, ok := addrs[domain]
		if !ok {
			addr = closed
		}
		return probe.Check(ctx, domain, probe.Options{Addr: addr, RootCAs: roots, Timeout: 2 * time.Second})
	})

	tests := []struct {
		input  string
		domain string
		status probe.Status
		group  string
		reason string // "" means any non-empty reason when status is error
	}{
		{"pq.example.com", "pq.example.com", probe.StatusPQ, "X25519MLKEM768", ""},
		{"classical.example.com", "classical.example.com", probe.StatusClassical, "X25519", ""},
		{"closed.example.com", "closed.example.com", probe.StatusError, "", ""},
		{"https://example.com/path", "example.com", probe.StatusPQ, "X25519MLKEM768", ""},
		{"not a domain!", "not a domain!", probe.StatusError, "", "not a domain: not a domain!"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
				Name:      "check_domain",
				Arguments: map[string]any{"domain": tt.input},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.IsError {
				t.Fatalf("tool error: %v", res.Content)
			}
			b, err := json.Marshal(res.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := json.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			want := []string{"cert_signature_algorithm", "domain", "group", "reason", "result", "tls_version"}
			if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
				t.Fatalf("structured content keys = %q, want %q", got, want)
			}
			var r probe.Result
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			if r.Domain != tt.domain || r.Status != tt.status || r.Group != tt.group {
				t.Fatalf("result = %+v, want domain %q, result %q, group %q", r, tt.domain, tt.status, tt.group)
			}
			if tt.status == probe.StatusError {
				if r.Reason == "" || (tt.reason != "" && r.Reason != tt.reason) {
					t.Fatalf("reason = %q, want %q (or any reason when that is empty)", r.Reason, tt.reason)
				}
			} else if r.Version != "TLS 1.3" || r.SignatureAlgorithm == "" || r.Reason != "" {
				t.Fatalf("result = %+v, want TLS 1.3, a signature algorithm and no reason", r)
			}
		})
	}
}

// TestCheckDomainConcurrencyLimit sends many check_domain calls at once and
// checks that no more than runner.DefaultLimit checks are in flight together.
func TestCheckDomainConcurrencyLimit(t *testing.T) {
	const calls = 3 * runner.DefaultLimit
	var mu sync.Mutex
	var inFlight, peak int
	cs := connect(t, func(_ context.Context, domain string) probe.Result {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return probe.Result{Domain: domain, Status: probe.StatusPQ}
	})

	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() {
			_, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
				Name:      "check_domain",
				Arguments: map[string]any{"domain": fmt.Sprintf("d%02d.example.com", i)},
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if peak > runner.DefaultLimit {
		t.Fatalf("peak checks in flight = %d, want at most %d", peak, runner.DefaultLimit)
	}
}
