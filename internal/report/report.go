// Package report formats check results for people and for CI.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/sslab-seth/pq-check/internal/probe"
)

// Writer writes results in one output format.
type Writer func(w io.Writer, results []probe.Result) error

// formats is the only list of output format names; the first is the default.
var formats = []struct {
	name  string
	write Writer
}{
	{"table", Table},
	{"json", JSON},
	{"md", Markdown},
}

// DefaultFormat is the format used when none is chosen.
var DefaultFormat = formats[0].name

// Lookup returns the writer for the format called name.
func Lookup(name string) (Writer, error) {
	var names []string
	for _, f := range formats {
		if f.name == name {
			return f.write, nil
		}
		names = append(names, f.name)
	}
	return nil, fmt.Errorf("unknown format %q (want %s or %s)",
		name, strings.Join(names[:len(names)-1], ", "), names[len(names)-1])
}

// columns are the columns of Table and Markdown, in order.
var columns = []struct {
	header string
	value  func(probe.Result) string
}{
	{"DOMAIN", func(r probe.Result) string { return r.Domain }},
	{"RESULT", func(r probe.Result) string { return string(r.Status) }},
	{"GROUP", func(r probe.Result) string { return r.Group }},
	{"TLS VERSION", func(r probe.Result) string { return r.Version }},
	{"CERT SIGNATURE", func(r probe.Result) string { return r.SignatureAlgorithm }},
	{"REASON", func(r probe.Result) string { return r.Reason }},
}

// headers and cells return one line's values, with an empty value as "-".
func headers() []string {
	h := make([]string, len(columns))
	for i, c := range columns {
		h[i] = c.header
	}
	return h
}

func cells(r probe.Result) []string {
	v := make([]string, len(columns))
	for i, c := range columns {
		v[i] = c.value(r)
		if v[i] == "" {
			v[i] = "-"
		}
	}
	return v
}

// Table writes results as an aligned table with a header row, one row per
// result in the order given. An empty field prints as "-".
func Table(w io.Writer, results []probe.Result) error {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(headers(), "\t"))
	for _, r := range results {
		fmt.Fprintln(tw, strings.Join(cells(r), "\t"))
	}
	return tw.Flush()
}

// Markdown writes results as a GitHub Markdown table with the same columns
// as Table, one row per result in the order given. An empty field prints as
// "-"; a "|" in a field is escaped and a line break becomes a space.
func Markdown(w io.Writer, results []probe.Result) error {
	line := func(v []string) string { return "| " + strings.Join(v, " | ") + " |\n" }
	sep := make([]string, len(columns))
	for i := range sep {
		sep[i] = "---"
	}
	var b strings.Builder
	b.WriteString(line(headers()))
	b.WriteString(line(sep))
	escape := strings.NewReplacer("|", `\|`, "\r\n", " ", "\r", " ", "\n", " ")
	for _, r := range results {
		v := cells(r)
		for i := range v {
			v[i] = escape.Replace(v[i])
		}
		b.WriteString(line(v))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Results is the --format json document: one entry per result, in order.
// The check_domains tool in pq-check mcp returns the same type, so both carry
// one contract. The top level is an object so that fields can be added later.
type Results struct {
	Results []probe.Result `json:"results"`
}

// JSON writes results as one Results object, {"results": [...]}, with one
// entry per result in the order given. The entries' field names are
// probe.Result's JSON names.
func JSON(w io.Writer, results []probe.Result) error {
	if results == nil {
		results = []probe.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(Results{results})
}
