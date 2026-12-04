package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// Bodies follow the examples in GitHub's REST API docs.
const (
	viewsJSON = `{"count":14,"uniques":3,"views":[
		{"timestamp":"2026-12-03T00:00:00Z","count":4,"uniques":1},
		{"timestamp":"2026-12-04T00:00:00Z","count":10,"uniques":2}]}`
	clonesJSON = `{"count":5,"uniques":2,"clones":[
		{"timestamp":"2026-12-04T00:00:00Z","count":5,"uniques":2}]}`
	repoJSON   = `{"id":1,"full_name":"sslab-seth/pq-check","created_at":"2026-12-03T22:15:00-05:00","stargazers_count":7,"watchers_count":7}`
	refCommit  = `{"ref":"refs/tags/v0.1.0","object":{"type":"commit","sha":"c0ffee"}}`
	refTag     = `{"ref":"refs/tags/v0.1.0","object":{"type":"tag","sha":"7a9"}}`
	commitJSON = `{"sha":"c0ffee","author":{"date":"2026-12-01T10:00:00Z"},"committer":{"date":"2026-12-05T23:30:00-05:00"}}`
	tagObjJSON = `{"sha":"7a9","tag":"v0.1.0","tagger":{"name":"o","date":"2026-12-06T09:00:00Z"},"object":{"type":"commit","sha":"c0ffee"}}`
	repoPath   = "/repos/sslab-seth/pq-check"
	tagRefPath = repoPath + "/git/ref/tags/v0.1.0"
)

// serve starts a local GitHub stand-in answering each path with its body; a
// body of "403" or "404" answers with that status instead.
func serve(t *testing.T, routes map[string]string) GitHub {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Errorf("%s: Authorization = %q", r.URL.Path, got)
		}
		body, ok := routes[r.URL.Path]
		switch {
		case !ok || body == "404":
			http.NotFound(w, r)
		case body == "403":
			http.Error(w, `{"message":"Resource not accessible"}`, http.StatusForbidden)
		default:
			w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	return &httpGitHub{base: srv.URL, token: "secret", hc: srv.Client()}
}

func TestHTTPTrafficAndRepo(t *testing.T) {
	gh := serve(t, map[string]string{
		repoPath + "/traffic/views":  viewsJSON,
		repoPath + "/traffic/clones": clonesJSON,
		repoPath:                     repoJSON,
	})
	ctx := context.Background()
	views, err := gh.Views(ctx)
	if want := []Day{{"2026-12-03", 1}, {"2026-12-04", 2}}; err != nil || !reflect.DeepEqual(views, want) {
		t.Errorf("Views = %v, %v; want %v", views, err, want)
	}
	clones, err := gh.Clones(ctx)
	if want := []Day{{"2026-12-04", 2}}; err != nil || !reflect.DeepEqual(clones, want) {
		t.Errorf("Clones = %v, %v; want %v", clones, err, want)
	}
	info, err := gh.Repo(ctx)
	if want := (RepoInfo{Stars: 7, Created: "2026-12-04"}); err != nil || info != want {
		t.Errorf("Repo = %+v, %v; want %+v", info, err, want)
	}
}

func TestHTTPTrafficForbidden(t *testing.T) {
	gh := serve(t, map[string]string{repoPath + "/traffic/views": "403"})
	_, err := gh.Views(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("Views error = %v, want an error naming the 403", err)
	}
}

func TestHTTPTagDate(t *testing.T) {
	tests := []struct {
		name   string
		routes map[string]string
		date   string
		ok     bool
	}{
		{"lightweight tag uses the committer date in UTC", map[string]string{
			tagRefPath: refCommit, repoPath + "/git/commits/c0ffee": commitJSON,
		}, "2026-12-06", true},
		{"annotated tag uses the tagger date", map[string]string{
			tagRefPath: refTag, repoPath + "/git/tags/7a9": tagObjJSON,
		}, "2026-12-06", true},
		{"no tag yet", map[string]string{}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			date, ok, err := serve(t, tt.routes).TagDate(context.Background(), "v0.1.0")
			if err != nil || date != tt.date || ok != tt.ok {
				t.Errorf("TagDate = %q, %v, %v; want %q, %v, nil", date, ok, err, tt.date, tt.ok)
			}
		})
	}
}
