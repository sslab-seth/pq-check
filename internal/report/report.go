// Package report formats check results for people and for CI.
package report

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/sslab-seth/pq-check/internal/probe"
)

// Table writes results as an aligned table with a header row, one row per
// result in the order given. An empty field prints as "-".
func Table(w io.Writer, results []probe.Result) error {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "DOMAIN\tRESULT\tGROUP\tTLS VERSION\tCERT SIGNATURE\tREASON")
	for _, r := range results {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(r.Domain), dash(string(r.Status)), dash(r.Group), dash(r.Version), dash(r.SignatureAlgorithm), dash(r.Reason))
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
