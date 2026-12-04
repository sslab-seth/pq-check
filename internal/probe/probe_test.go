package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// startTLS starts a local TLS server on 127.0.0.1 that allows only the given
// groups, and returns its address and a pool that trusts its certificate.
// httptest's certificate covers example.com, so checks use that as the domain.
func startTLS(t *testing.T, curves ...tls.CurveID) (string, *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{CurvePreferences: curves}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s.Listener.Addr().String(), roots
}

func TestCheckGroups(t *testing.T) {
	tests := []struct {
		curve  tls.CurveID
		status Status
		group  string
	}{
		{tls.X25519MLKEM768, StatusPQ, "X25519MLKEM768"},
		{tls.SecP256r1MLKEM768, StatusPQ, "SecP256r1MLKEM768"},
		{tls.X25519, StatusClassical, "X25519"},
		{tls.CurveP256, StatusClassical, "CurveP256"},
	}
	for _, tt := range tests {
		t.Run(tt.group, func(t *testing.T) {
			addr, roots := startTLS(t, tt.curve)
			got := Check(context.Background(), "example.com", Options{Addr: addr, RootCAs: roots})
			want := Result{Domain: "example.com", Status: tt.status, Group: tt.group, Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"}
			if got != want {
				t.Fatalf("Check = %+v, want %+v", got, want)
			}
		})
	}
}

func TestCheckUntrustedCertificate(t *testing.T) {
	addr, _ := startTLS(t, tls.X25519MLKEM768)
	got := Check(context.Background(), "example.com", Options{Addr: addr})
	if got.Status != StatusError || got.Reason == "" {
		t.Fatalf("Check = %+v, want an error with a reason", got)
	}
}

func TestCheckNothingListening(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	got := Check(context.Background(), "example.com", Options{Addr: addr})
	if got.Status != StatusError || got.Reason == "" {
		t.Fatalf("Check = %+v, want an error with a reason", got)
	}
}

func TestCheckTimeout(t *testing.T) {
	// A listener that accepts connections and never answers the handshake.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.Conn, 1)
	go func() {
		defer close(conns)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	t.Cleanup(func() {
		l.Close()
		for c := range conns {
			c.Close()
		}
	})

	start := time.Now()
	got := Check(context.Background(), "example.com", Options{Addr: l.Addr().String(), Timeout: 200 * time.Millisecond})
	elapsed := time.Since(start)

	if got.Status != StatusError || got.Reason == "" {
		t.Fatalf("Check = %+v, want an error with a reason", got)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Check took %s, want it to give up near the 200ms timeout", elapsed)
	}
}

func TestDefaultTimeout(t *testing.T) {
	if DefaultTimeout != 10*time.Second {
		t.Fatalf("DefaultTimeout = %s, want 10s", DefaultTimeout)
	}
	if got := (Options{}).timeout(); got != DefaultTimeout {
		t.Fatalf("zero Options timeout = %s, want %s", got, DefaultTimeout)
	}
}

func TestHost(t *testing.T) {
	for _, in := range []string{
		"example.com",
		"https://example.com",
		"HTTP://example.com/",
		"example.com/path?q=1",
		"https://example.com:443/a",
		"example.com:443",
		"example.com#top",
	} {
		if got, err := host(in); got != "example.com" || err != nil {
			t.Errorf("host(%q) = %q, %v; want %q", in, got, err, "example.com")
		}
	}
	for _, in := range []string{
		"",
		"https://",
		"example.com:8443",
		"user@example.com",
		"[::1]",
		"exa mple.com",
		"example.com,",
		`"example.com"`,
		"example.com;",
	} {
		if got, err := host(in); err == nil || !strings.Contains(err.Error(), "not a domain") {
			t.Errorf("host(%q) = %q, %v; want a \"not a domain\" error", in, got, err)
		}
	}
}

func TestCheckPastedURL(t *testing.T) {
	addr, roots := startTLS(t, tls.X25519MLKEM768)
	got := Check(context.Background(), "https://a.example.com:443/path", Options{Addr: addr, RootCAs: roots})
	if got.Domain != "a.example.com" || got.Status != StatusPQ {
		t.Fatalf("Check = %+v, want domain a.example.com and pq", got)
	}
}

func TestCheckNotADomain(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	got := Check(context.Background(), "example.com:8443", Options{Addr: addr})
	want := Result{Domain: "example.com:8443", Status: StatusError, Reason: "not a domain: example.com:8443"}
	if got != want {
		t.Fatalf("Check = %+v, want %+v (no dial)", got, want)
	}
}
