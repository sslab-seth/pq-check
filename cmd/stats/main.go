// Command stats prints the bet's signal for pq-check (see "The bet" in
// docs/PRD.md): unique visitors and cloners summed per day since the v0.1 tag, and
// the current star count. GitHub keeps only 14 days of traffic, so each run
// merges what it sees into a local history file, replacing each day it saw.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	repo = "sslab-seth/pq-check"
	// betTag is the v0.1 release's tag. Go module versions are full semver,
	// so the release is tagged v0.1.0.
	betTag = "v0.1.0"
	howTo  = "stats: to record traffic, set GITHUB_TOKEN to a token with push access to " + repo +
		" and run this at least every 14 days; each run adds GitHub's daily counts to data/traffic-history.json"
	noTraffic = "stats: no traffic recorded yet"
)

var historyPath = filepath.Join("data", "traffic-history.json")

func main() {
	os.Exit(run(context.Background(), os.Getenv("GITHUB_TOKEN"), newHTTPGitHub, historyPath, os.Stdout, os.Stderr))
}

// run is the testable entry point. It prints the bet's line to stdout and
// returns the exit code. Without a token it touches neither GitHub nor the
// history. Any GitHub error exits 1 and leaves the history as it was.
func run(ctx context.Context, token string, newGitHub func(token string) GitHub, path string, stdout, stderr io.Writer) int {
	if token == "" {
		fmt.Fprintln(stdout, formatLine("-", 0, 0, 0, 0))
		fmt.Fprintln(stderr, howTo)
		return 0
	}
	h, err := loadHistory(path)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	gh := newGitHub(token)
	views, err := gh.Views(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	clones, err := gh.Clones(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	info, err := gh.Repo(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	tagDate, tagOK, err := gh.TagDate(ctx, betTag)
	if err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	h = merge(h, views, clones, info)
	if err := saveHistory(path, h); err != nil {
		fmt.Fprintf(stderr, "stats: %v\n", err)
		return 1
	}
	since, visitors, cloners, days := summarize(h, tagDate, tagOK)
	fmt.Fprintln(stdout, formatLine(since, visitors, cloners, info.Stars, days))
	if days == 0 {
		fmt.Fprintln(stderr, noTraffic)
	}
	return 0
}

// formatLine renders the bet's line. It is the only place that knows its format.
func formatLine(since string, visitors, cloners, stars, days int) string {
	return fmt.Sprintf("since %s: visitors=%d cloners=%d stars=%d days_recorded=%d", since, visitors, cloners, stars, days)
}
