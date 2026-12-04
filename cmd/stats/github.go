package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Day is one day of GitHub traffic: the date (YYYY-MM-DD, UTC) and that day's
// unique count.
type Day struct {
	Date    string
	Uniques int
}

// GitHub is what stats reads from GitHub. Tests use a fake.
type GitHub interface {
	Views(ctx context.Context) ([]Day, error)
	Clones(ctx context.Context) ([]Day, error)
	Repo(ctx context.Context) (RepoInfo, error)
	// TagDate returns the date the tag was made (UTC, YYYY-MM-DD), or
	// ok=false with a nil error if the tag does not exist.
	TagDate(ctx context.Context, tag string) (date string, ok bool, err error)
}

// RepoInfo is the repository's current star count and the date it was
// created (YYYY-MM-DD, UTC).
type RepoInfo struct {
	Stars   int
	Created string
}

// httpGitHub reads repo through the GitHub REST API.
type httpGitHub struct {
	base  string
	token string
	hc    *http.Client
}

func newHTTPGitHub(token string) GitHub {
	return &httpGitHub{base: "https://api.github.com", token: token, hc: &http.Client{Timeout: 10 * time.Second}}
}

// errNotFound marks a 404, so TagDate can tell "no tag yet" from a failure.
var errNotFound = errors.New("not found")

// get fetches path and decodes its JSON body into v. Any non-2xx status is an error.
func (g *httpGitHub) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pq-check-stats")
	resp, err := g.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("GET %s: %s: %w", path, resp.Status, errNotFound)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

// trafficBody is the shape of both traffic endpoints; each fills one list.
type trafficBody struct {
	Views  []trafficCount `json:"views"`
	Clones []trafficCount `json:"clones"`
}

type trafficCount struct {
	Timestamp string `json:"timestamp"`
	Uniques   int    `json:"uniques"`
}

func (g *httpGitHub) Views(ctx context.Context) ([]Day, error) {
	b, err := g.traffic(ctx, "views")
	if err != nil {
		return nil, err
	}
	return toDays(b.Views)
}

func (g *httpGitHub) Clones(ctx context.Context) ([]Day, error) {
	b, err := g.traffic(ctx, "clones")
	if err != nil {
		return nil, err
	}
	return toDays(b.Clones)
}

// traffic reads one traffic endpoint. GitHub answers 403 or 404 there when
// the token lacks push access, which is not the same as no traffic, so the
// error says so.
func (g *httpGitHub) traffic(ctx context.Context, kind string) (trafficBody, error) {
	var b trafficBody
	if err := g.get(ctx, "/repos/"+repo+"/traffic/"+kind, &b); err != nil {
		return b, fmt.Errorf("%w (the traffic API needs a token with push access to %s)", err, repo)
	}
	return b, nil
}

func toDays(counts []trafficCount) ([]Day, error) {
	days := make([]Day, 0, len(counts))
	for _, c := range counts {
		date, err := utcDate(c.Timestamp)
		if err != nil {
			return nil, err
		}
		days = append(days, Day{Date: date, Uniques: c.Uniques})
	}
	return days, nil
}

func (g *httpGitHub) Repo(ctx context.Context) (RepoInfo, error) {
	var b struct {
		StargazersCount int    `json:"stargazers_count"`
		CreatedAt       string `json:"created_at"`
	}
	if err := g.get(ctx, "/repos/"+repo, &b); err != nil {
		return RepoInfo{}, err
	}
	created, err := utcDate(b.CreatedAt)
	return RepoInfo{Stars: b.StargazersCount, Created: created}, err
}

// TagDate resolves a lightweight tag (pointing at a commit: the committer
// date) or an annotated tag (pointing at a tag object: the tagger date).
func (g *httpGitHub) TagDate(ctx context.Context, tag string) (string, bool, error) {
	var ref struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	err := g.get(ctx, "/repos/"+repo+"/git/ref/tags/"+tag, &ref)
	if errors.Is(err, errNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	type signature struct {
		Date string `json:"date"`
	}
	var obj struct {
		Committer signature `json:"committer"`
		Tagger    signature `json:"tagger"`
	}
	var date string
	switch ref.Object.Type {
	case "commit":
		err = g.get(ctx, "/repos/"+repo+"/git/commits/"+ref.Object.SHA, &obj)
		date = obj.Committer.Date
	case "tag":
		err = g.get(ctx, "/repos/"+repo+"/git/tags/"+ref.Object.SHA, &obj)
		date = obj.Tagger.Date
	default:
		return "", false, fmt.Errorf("tag %s points at a %q, not a commit or tag", tag, ref.Object.Type)
	}
	if err != nil {
		return "", false, err
	}
	d, err := utcDate(date)
	return d, err == nil, err
}

// utcDate turns an RFC 3339 timestamp into its UTC date, YYYY-MM-DD.
func utcDate(ts string) (string, error) {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return "", fmt.Errorf("parse timestamp %q: %w", ts, err)
	}
	return t.UTC().Format("2006-01-02"), nil
}
