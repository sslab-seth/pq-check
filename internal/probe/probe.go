// Package probe performs one TLS handshake to a domain and reports which
// key-exchange group it negotiated.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultTimeout bounds one whole check: DNS, TCP connect and the handshake.
const DefaultTimeout = 10 * time.Second

// Status is the verdict of one check.
type Status string

const (
	StatusPQ        Status = "pq"
	StatusClassical Status = "classical"
	StatusError     Status = "error"
)

// hybridMLKEM is the only definition of "pq" in this project: a domain is
// post-quantum when the negotiated group is one of these hybrid ML-KEM groups.
var hybridMLKEM = map[tls.CurveID]bool{
	tls.X25519MLKEM768:     true,
	tls.SecP256r1MLKEM768:  true,
	tls.SecP384r1MLKEM1024: true,
}

// Result is what one handshake measured.
//
// The JSON names are the output contract shared by --format json and the MCP
// tools: every key is always present ("" when there is no value), names never
// change once released, and fields are only ever added.
type Result struct {
	Domain             string `json:"domain"`
	Status             Status `json:"result"`
	Group              string `json:"group"`                    // negotiated key-exchange group, e.g. "X25519MLKEM768"; empty on error
	Version            string `json:"tls_version"`              // e.g. "TLS 1.3"; empty on error
	SignatureAlgorithm string `json:"cert_signature_algorithm"` // leaf certificate signature algorithm, e.g. "SHA256-RSA"; informational only; empty on error
	Reason             string `json:"reason"`                   // why the check failed; set only when Status is StatusError
}

// Options adjusts a check. The zero value checks <domain>:443 against the
// system roots with DefaultTimeout.
type Options struct {
	Timeout time.Duration  // 0 means DefaultTimeout
	Addr    string         // address to dial; "" means <domain>:443
	RootCAs *x509.CertPool // nil means the system roots
}

func (o Options) timeout() time.Duration {
	if o.Timeout == 0 {
		return DefaultTimeout
	}
	return o.Timeout
}

// Check performs one TLS handshake to the domain named by input, with SNI set
// to that domain and the client's default key-share preferences (which offer
// the hybrid ML-KEM groups), and reports the group the server chose. It makes
// one attempt and never retries. The certificate is verified, so a result
// describes a server that proved it is the domain.
//
// input is a domain or a pasted URL holding one: a leading http:// or https://, a
// trailing path and a :443 port are dropped, and the result reports the bare
// domain. Input that is still not a domain is an error result, made without
// dialing.
func Check(ctx context.Context, input string, opts Options) Result {
	domain, err := host(input)
	if err != nil {
		return Result{Domain: input, Status: StatusError, Reason: err.Error()}
	}
	timeout := opts.timeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := opts.Addr
	if addr == "" {
		addr = net.JoinHostPort(domain, "443")
	}
	d := tls.Dialer{Config: &tls.Config{ServerName: domain, RootCAs: opts.RootCAs}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		reason := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			reason = fmt.Sprintf("timed out after %s", timeout)
		}
		return Result{Domain: domain, Status: StatusError, Reason: reason}
	}
	defer conn.Close()

	state := conn.(*tls.Conn).ConnectionState()
	status := StatusClassical
	if hybridMLKEM[state.CurveID] {
		status = StatusPQ
	}
	r := Result{
		Domain:  domain,
		Status:  status,
		Group:   state.CurveID.String(),
		Version: tls.VersionName(state.Version),
	}
	if len(state.PeerCertificates) > 0 {
		r.SignatureAlgorithm = state.PeerCertificates[0].SignatureAlgorithm.String()
	}
	return r
}

// host turns a domain, or a URL pasted from a browser, into the bare domain:
// it drops a leading http:// or https://, anything from the first /, ? or #,
// and a :443 port. What is left may hold only ASCII letters, digits, -, . and
// _; deeper checks are left to DNS and the handshake.
func host(input string) (string, error) {
	h := strings.TrimSpace(input)
	for _, scheme := range []string{"https://", "http://"} {
		if len(h) >= len(scheme) && strings.EqualFold(h[:len(scheme)], scheme) {
			h = h[len(scheme):]
			break
		}
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ":443")
	if h == "" || strings.ContainsFunc(h, notHostChar) {
		return "", fmt.Errorf("not a domain: %s", input)
	}
	return h, nil
}

// notHostChar reports whether r cannot appear in a host name.
func notHostChar(r rune) bool {
	return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '.' || r == '_')
}
