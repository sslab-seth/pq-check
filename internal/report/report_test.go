package report

import (
	"bytes"
	"testing"

	"github.com/sslab-seth/pq-check/internal/probe"
)

func TestTable(t *testing.T) {
	results := []probe.Result{
		{Domain: "pq.example.com", Status: probe.StatusPQ, Group: "X25519MLKEM768", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"},
		{Domain: "classical.example.com", Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.2", SignatureAlgorithm: "ECDSA-SHA384"},
		{Domain: "down.example.com", Status: probe.StatusError, Reason: "timed out after 10s"},
	}
	want := "" +
		"DOMAIN                 RESULT     GROUP           TLS VERSION  CERT SIGNATURE  REASON\n" +
		"pq.example.com         pq         X25519MLKEM768  TLS 1.3      SHA256-RSA      -\n" +
		"classical.example.com  classical  X25519          TLS 1.2      ECDSA-SHA384    -\n" +
		"down.example.com       error      -               -            -               timed out after 10s\n"
	var out bytes.Buffer
	if err := Table(&out, results); err != nil {
		t.Fatal(err)
	}
	if out.String() != want {
		t.Fatalf("Table output:\n%s\nwant:\n%s", out.String(), want)
	}
}
