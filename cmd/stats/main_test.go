package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGitHub returns fixed answers and never touches the network.
type fakeGitHub struct {
	views, clones []Day
	repo          RepoInfo
	tagDate       string // "" means no tag
	err           error  // returned by Views
}

func (f *fakeGitHub) Views(context.Context) ([]Day, error)   { return f.views, f.err }
func (f *fakeGitHub) Clones(context.Context) ([]Day, error)  { return f.clones, nil }
func (f *fakeGitHub) Repo(context.Context) (RepoInfo, error) { return f.repo, nil }
func (f *fakeGitHub) TagDate(_ context.Context, tag string) (string, bool, error) {
	// The v0.1 release is tagged v0.1.0: Go module versions are full semver.
	if tag != "v0.1.0" {
		return "", false, errors.New("unexpected tag " + tag)
	}
	return f.tagDate, f.tagDate != "", nil
}

// runWith runs stats with a token against fake, keeping history at path.
func runWith(t *testing.T, fake *fakeGitHub, path string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), "token", func(string) GitHub { return fake }, path, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestNoToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "traffic-history.json")
	var out, errOut bytes.Buffer
	code := run(context.Background(), "", func(string) GitHub {
		t.Fatal("GitHub client was constructed without a token")
		return nil
	}, path, &out, &errOut)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if got, want := out.String(), "since -: visitors=0 cloners=0 stars=0 days_recorded=0\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if !strings.Contains(errOut.String(), "GITHUB_TOKEN") {
		t.Errorf("stderr = %q, want a message naming GITHUB_TOKEN", errOut.String())
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Errorf("history directory was created (stat err = %v)", err)
	}
}

func TestTokenNoHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	code, out, errOut := runWith(t, &fakeGitHub{repo: RepoInfo{Stars: 2}}, path)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if want := "since -: visitors=0 cloners=0 stars=2 days_recorded=0\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	// The token is set, so the hint to set one would mislead.
	if want := noTraffic + "\n"; errOut != want {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
}

func TestDaysBeforeCreationNotRecorded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	// A history written before this rule, holding a day before creation.
	stale := `{"stars":0,"days":[{"date":"2026-11-25","visitors":0,"cloners":0}]}`
	if err := os.WriteFile(path, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	// GitHub reports 14 days, back to before the repository existed.
	var views []Day
	for d := 21; d <= 30; d++ {
		views = append(views, Day{fmt.Sprintf("2026-11-%02d", d), 0})
	}
	views = append(views, Day{"2026-12-01", 0}, Day{"2026-12-02", 0}, Day{"2026-12-03", 2}, Day{"2026-12-04", 1})
	_, out, _ := runWith(t, &fakeGitHub{views: views, repo: RepoInfo{Stars: 1, Created: "2026-12-03"}}, path)
	if want := "since 2026-12-03: visitors=3 cloners=0 stars=1 days_recorded=2\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "2026-11") || strings.Contains(string(saved), "2026-12-02") {
		t.Errorf("history kept days before creation:\n%s", saved)
	}
}

func TestSameDayTwiceIsNotDoubleCounted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	runWith(t, &fakeGitHub{
		views:  []Day{{"2026-12-05", 3}, {"2026-12-06", 2}},
		clones: []Day{{"2026-12-06", 1}},
		repo:   RepoInfo{Stars: 1},
	}, path)
	// Same day again; today's count has grown from 2 to 5.
	code, out, _ := runWith(t, &fakeGitHub{
		views:  []Day{{"2026-12-05", 3}, {"2026-12-06", 5}},
		clones: []Day{{"2026-12-06", 1}},
		repo:   RepoInfo{Stars: 1},
	}, path)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if want := "since 2026-12-05: visitors=8 cloners=1 stars=1 days_recorded=2\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestOldDaysSurvive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	runWith(t, &fakeGitHub{views: []Day{{"2026-12-01", 1}, {"2026-12-02", 2}}}, path)
	_, out, _ := runWith(t, &fakeGitHub{views: []Day{{"2026-12-03", 4}}}, path)
	if want := "since 2026-12-01: visitors=7 cloners=0 stars=0 days_recorded=3\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestCountsFromTagDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	_, out, errOut := runWith(t, &fakeGitHub{
		views:   []Day{{"2026-12-01", 1}, {"2026-12-02", 2}, {"2026-12-03", 4}, {"2026-12-04", 8}},
		clones:  []Day{{"2026-12-02", 1}, {"2026-12-04", 3}},
		repo:    RepoInfo{Stars: 5},
		tagDate: "2026-12-03",
	}, path)
	if want := "since 2026-12-03: visitors=12 cloners=3 stars=5 days_recorded=2\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want nothing", errOut)
	}
}

func TestAPIErrorLeavesHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	runWith(t, &fakeGitHub{views: []Day{{"2026-12-01", 1}}}, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runWith(t, &fakeGitHub{views: []Day{{"2026-12-01", 9}}, err: errors.New("boom")}, path)
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if out != "" || !strings.Contains(errOut, "boom") {
		t.Errorf("stdout = %q, stderr = %q; want no line and the error", out, errOut)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("history changed after a failed run:\nbefore %s\nafter  %s", before, after)
	}
}

func TestCorruptHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-history.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runWith(t, &fakeGitHub{}, path)
	if code != 1 || !strings.Contains(errOut, path) {
		t.Errorf("exit code = %d, stderr = %q; want 1 and the file named", code, errOut)
	}
}
