package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sslab-seth/pq-check/internal/probe"
)

var mixed = []probe.Result{
	{Domain: "pq.example.com", Status: probe.StatusPQ, Group: "X25519MLKEM768", Version: "TLS 1.3", SignatureAlgorithm: "SHA256-RSA"},
	{Domain: "classical.example.com", Status: probe.StatusClassical, Group: "X25519", Version: "TLS 1.2", SignatureAlgorithm: "ECDSA-SHA384"},
	{Domain: "down.example.com", Status: probe.StatusError, Reason: "timed out after 10s"},
}

func write(t *testing.T, w Writer, results []probe.Result) string {
	t.Helper()
	var out bytes.Buffer
	if err := w(&out, results); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestTable(t *testing.T) {
	want := "" +
		"DOMAIN                 RESULT     GROUP           TLS VERSION  CERT SIGNATURE  REASON\n" +
		"pq.example.com         pq         X25519MLKEM768  TLS 1.3      SHA256-RSA      -\n" +
		"classical.example.com  classical  X25519          TLS 1.2      ECDSA-SHA384    -\n" +
		"down.example.com       error      -               -            -               timed out after 10s\n"
	if got := write(t, Table, mixed); got != want {
		t.Fatalf("Table output:\n%s\nwant:\n%s", got, want)
	}
}

// TestJSON pins the exact bytes: the field names are a released contract, so
// renaming a field or its tag must fail here.
func TestJSON(t *testing.T) {
	want := `{
  "results": [
    {
      "domain": "pq.example.com",
      "result": "pq",
      "group": "X25519MLKEM768",
      "tls_version": "TLS 1.3",
      "cert_signature_algorithm": "SHA256-RSA",
      "reason": ""
    },
    {
      "domain": "classical.example.com",
      "result": "classical",
      "group": "X25519",
      "tls_version": "TLS 1.2",
      "cert_signature_algorithm": "ECDSA-SHA384",
      "reason": ""
    },
    {
      "domain": "down.example.com",
      "result": "error",
      "group": "",
      "tls_version": "",
      "cert_signature_algorithm": "",
      "reason": "timed out after 10s"
    }
  ]
}
`
	got := write(t, JSON, mixed)
	if got != want {
		t.Fatalf("JSON output:\n%s\nwant:\n%s", got, want)
	}
	var doc struct{ Results []probe.Result }
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if len(doc.Results) != len(mixed) {
		t.Fatalf("got %d entries, want %d", len(doc.Results), len(mixed))
	}
	for i := range mixed {
		if doc.Results[i] != mixed[i] {
			t.Fatalf("entry %d = %+v, want %+v", i, doc.Results[i], mixed[i])
		}
	}

	if got, want := write(t, JSON, nil), "{\n  \"results\": []\n}\n"; got != want {
		t.Fatalf("JSON with no results = %q, want %q", got, want)
	}
}

func TestMarkdown(t *testing.T) {
	want := "" +
		"| DOMAIN | RESULT | GROUP | TLS VERSION | CERT SIGNATURE | REASON |\n" +
		"| --- | --- | --- | --- | --- | --- |\n" +
		"| pq.example.com | pq | X25519MLKEM768 | TLS 1.3 | SHA256-RSA | - |\n" +
		"| classical.example.com | classical | X25519 | TLS 1.2 | ECDSA-SHA384 | - |\n" +
		"| down.example.com | error | - | - | - | timed out after 10s |\n"
	if got := write(t, Markdown, mixed); got != want {
		t.Fatalf("Markdown output:\n%s\nwant:\n%s", got, want)
	}

	// Reasons are arbitrary error text: a pipe or a line break must not
	// break the table.
	odd := []probe.Result{{Domain: "odd.example.com", Status: probe.StatusError, Reason: "a | b\r\nc\nd"}}
	wantRow := "| odd.example.com | error | - | - | - | a \\| b c d |\n"
	if got := write(t, Markdown, odd); !strings.HasSuffix(got, wantRow) || strings.Count(got, "\n") != 3 {
		t.Fatalf("Markdown output:\n%s\nwant last row:\n%s", got, wantRow)
	}
}

func TestLookup(t *testing.T) {
	for _, name := range []string{"table", "json", "md", DefaultFormat} {
		if w, err := Lookup(name); err != nil || w == nil {
			t.Errorf("Lookup(%q) = %v, %v; want a writer", name, w, err)
		}
	}
	for _, name := range []string{"xml", "", "JSON"} {
		_, err := Lookup(name)
		if err == nil {
			t.Fatalf("Lookup(%q) succeeded, want an error", name)
		}
		for _, mention := range []string{"unknown format", "table", "json", "md"} {
			if !strings.Contains(err.Error(), mention) {
				t.Errorf("Lookup(%q) error %q, want it to mention %q", name, err, mention)
			}
		}
	}
}
