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
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sslab-seth/pq-check/internal/probe"
	"github.com/sslab-seth/pq-check/internal/report"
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
	tools := map[string]*sdk.Tool{}
	for _, tool := range res.Tools {
		tools[tool.Name] = tool
	}
	if got := slices.Sorted(maps.Keys(tools)); !slices.Equal(got, []string{"check_domain", "check_domains"}) {
		t.Fatalf("tools = %q, want check_domain and check_domains", got)
	}
	if !strings.Contains(tools["check_domains"].Description, "100") {
		t.Fatalf("check_domains description = %q, want it to state the limit of 100", tools["check_domains"].Description)
	}
	for name, required := range map[string]string{"check_domain": "domain", "check_domains": "domains"} {
		tool := tools[name]
		if tool.Description == "" {
			t.Fatalf("%s has no description", name)
		}
		var schema struct {
			Type     string   `json:"type"`
			Required []string `json:"required"`
		}
		b, _ := json.Marshal(tool.InputSchema)
		if err := json.Unmarshal(b, &schema); err != nil {
			t.Fatal(err)
		}
		if schema.Type != "object" || !slices.Equal(schema.Required, []string{required}) {
			t.Fatalf("%s input schema = %s, want an object that requires %s", name, b, required)
		}
	}
}

// localCheck returns a check that runs probe.Check against local TLS servers:
// pq.example.com and https://example.com/path reach a server that allows only
// X25519MLKEM768, classical.example.com one that allows only X25519, and any
// other domain a closed port.
func localCheck(t *testing.T) runner.CheckFunc {
	t.Helper()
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
	return func(ctx context.Context, domain string) probe.Result {
		addr, ok := addrs[domain]
		if !ok {
			addr = closed
		}
		return probe.Check(ctx, domain, probe.Options{Addr: addr, RootCAs: roots, Timeout: 2 * time.Second})
	}
}

// localTests are the inputs localCheck serves and the results they give.
var localTests = []struct {
	input  string
	domain string
	status probe.Status
	group  string
	reason string // "" means any non-empty reason when status is error
}{
	{"classical.example.com", "classical.example.com", probe.StatusClassical, "X25519", ""},
	{"pq.example.com", "pq.example.com", probe.StatusPQ, "X25519MLKEM768", ""},
	{"closed.example.com", "closed.example.com", probe.StatusError, "", ""},
	{"https://example.com/path", "example.com", probe.StatusPQ, "X25519MLKEM768", ""},
	{"not a domain!", "not a domain!", probe.StatusError, "", "not a domain: not a domain!"},
}

// checkRecord checks that the JSON record b has exactly probe.Result's six
// fields and the values localTests expects for input i.
func checkRecord(t *testing.T, i int, b []byte) {
	t.Helper()
	tt := localTests[i]
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"cert_signature_algorithm", "domain", "group", "reason", "result", "tls_version"}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
		t.Fatalf("%s: keys = %q, want %q", tt.input, got, want)
	}
	var r probe.Result
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.Domain != tt.domain || r.Status != tt.status || r.Group != tt.group {
		t.Fatalf("%s: result = %+v, want domain %q, result %q, group %q", tt.input, r, tt.domain, tt.status, tt.group)
	}
	if tt.status == probe.StatusError {
		if r.Reason == "" || (tt.reason != "" && r.Reason != tt.reason) {
			t.Fatalf("%s: reason = %q, want %q (or any reason when that is empty)", tt.input, r.Reason, tt.reason)
		}
	} else if r.Version != "TLS 1.3" || r.SignatureAlgorithm == "" || r.Reason != "" {
		t.Fatalf("%s: result = %+v, want TLS 1.3, a signature algorithm and no reason", tt.input, r)
	}
}

func TestCheckDomainLocal(t *testing.T) {
	cs := connect(t, localCheck(t))
	for i, tt := range localTests {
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
			checkRecord(t, i, b)
		})
	}
}

// TestCheckDomainsLocal checks every localTests input in one check_domains
// call: one entry per input, in input order, and the failing ones do not stop
// the others.
func TestCheckDomainsLocal(t *testing.T) {
	cs := connect(t, localCheck(t))
	var inputs []string
	for _, tt := range localTests {
		inputs = append(inputs, tt.input)
	}
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
		Name:      "check_domains",
		Arguments: map[string]any{"domains": inputs},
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
	var doc map[string][]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(doc)); !slices.Equal(got, []string{"results"}) {
		t.Fatalf("structured content keys = %q, want only results", got)
	}
	if len(doc["results"]) != len(localTests) {
		t.Fatalf("got %d results, want %d: %s", len(doc["results"]), len(localTests), b)
	}
	for i, r := range doc["results"] {
		checkRecord(t, i, r)
	}
}

// TestCheckDomainsConcurrencyLimit checks 100 domains in one check_domains
// call and shows the server reaches runner.DefaultLimit handshakes in flight
// but never exceeds it. The first checks wait until the limit is in flight,
// then hold a moment so that starting more than the limit would be caught.
func TestCheckDomainsConcurrencyLimit(t *testing.T) {
	var (
		mu             sync.Mutex
		inFlight, peak int
		once           sync.Once
	)
	full := make(chan struct{})
	cs := connect(t, func(_ context.Context, domain string) probe.Result {
		mu.Lock()
		inFlight++
		n := inFlight
		peak = max(peak, n)
		mu.Unlock()
		defer func() { mu.Lock(); inFlight--; mu.Unlock() }()

		if n == runner.DefaultLimit {
			once.Do(func() {
				time.Sleep(20 * time.Millisecond)
				close(full)
			})
		}
		select {
		case <-full:
		case <-time.After(5 * time.Second):
			t.Error("the limit was never reached")
		}
		return probe.Result{Domain: domain, Status: probe.StatusPQ}
	})

	domains := make([]string, MaxDomains)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%03d.example.com", i)
	}
	got := callCheckDomains(t, cs, domains)
	if len(got) != len(domains) {
		t.Fatalf("got %d results, want %d", len(got), len(domains))
	}
	for i, r := range got {
		if r.Domain != domains[i] {
			t.Fatalf("result %d is for %q, want %q", i, r.Domain, domains[i])
		}
	}
	if peak != runner.DefaultLimit {
		t.Fatalf("peak checks in flight = %d, want %d", peak, runner.DefaultLimit)
	}
}

// TestCheckDomainsCap shows that a call with no domains or more than
// MaxDomains is a tool error that states the limit and makes no handshakes,
// and that exactly MaxDomains is accepted.
func TestCheckDomainsCap(t *testing.T) {
	cs := connect(t, func(context.Context, string) probe.Result {
		t.Error("check was called")
		return probe.Result{}
	})
	for _, n := range []int{0, MaxDomains + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			domains := make([]string, n)
			for i := range domains {
				domains[i] = "example.com"
			}
			res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
				Name:      "check_domains",
				Arguments: map[string]any{"domains": domains},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || len(res.Content) != 1 {
				t.Fatalf("result = %+v, want one tool error", res)
			}
			want := fmt.Sprintf("check_domains accepts 1 to 100 domains per call; got %d", n)
			if text, ok := res.Content[0].(*sdk.TextContent); !ok || text.Text != want {
				t.Fatalf("content = %#v, want text %q", res.Content[0], want)
			}
		})
	}

	t.Run(fmt.Sprint(MaxDomains), func(t *testing.T) {
		cs := connect(t, func(_ context.Context, domain string) probe.Result {
			return probe.Result{Domain: domain, Status: probe.StatusClassical}
		})
		domains := make([]string, MaxDomains)
		for i := range domains {
			domains[i] = "example.com"
		}
		if got := callCheckDomains(t, cs, domains); len(got) != MaxDomains {
			t.Fatalf("got %d results, want %d", len(got), MaxDomains)
		}
	})
}

// callCheckDomains calls check_domains and returns its results, failing the
// test on a tool error.
func callCheckDomains(t *testing.T, cs *sdk.ClientSession, domains []string) []probe.Result {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
		Name:      "check_domains",
		Arguments: map[string]any{"domains": domains},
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
	var doc report.Results
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Results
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
