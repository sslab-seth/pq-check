package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// history is the local traffic record: one entry per day, sorted by date,
// plus the latest star count.
type history struct {
	Stars int          `json:"stars"`
	Days  []historyDay `json:"days"`
}

type historyDay struct {
	Date     string `json:"date"` // YYYY-MM-DD, UTC
	Visitors int    `json:"visitors"`
	Cloners  int    `json:"cloners"`
}

// loadHistory reads the history at path. A missing file is an empty history.
func loadHistory(path string) (history, error) {
	var h history
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("read %s: %w", path, err)
	}
	return h, nil
}

// merge sets each day GitHub returned to GitHub's count, replacing what was
// stored rather than adding to it, so a day seen on several runs counts once
// and a day still in progress takes its latest count. Days GitHub no longer
// returns keep their stored counts. Days before the repository was created
// are dropped, stored or new: GitHub reports zeros for them, and they would
// inflate days_recorded.
func merge(h history, views, clones []Day, info RepoInfo) history {
	byDate := make(map[string]historyDay, len(h.Days))
	for _, d := range h.Days {
		byDate[d.Date] = d
	}
	for _, v := range views {
		d := byDate[v.Date]
		d.Date, d.Visitors = v.Date, v.Uniques
		byDate[v.Date] = d
	}
	for _, c := range clones {
		d := byDate[c.Date]
		d.Date, d.Cloners = c.Date, c.Uniques
		byDate[c.Date] = d
	}
	out := history{Stars: info.Stars, Days: make([]historyDay, 0, len(byDate))}
	for _, d := range byDate {
		if d.Date >= info.Created {
			out.Days = append(out.Days, d)
		}
	}
	sort.Slice(out.Days, func(i, j int) bool { return out.Days[i].Date < out.Days[j].Date })
	return out
}

// saveHistory writes h to path through a temporary file, so an interrupted
// write leaves the previous history intact.
func saveHistory(path string, h history) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// summarize sums the days from since onward. since is the tag date when the
// tag exists, else the first recorded day, else "-" (nothing recorded).
func summarize(h history, tagDate string, tagOK bool) (since string, visitors, cloners, days int) {
	switch {
	case tagOK:
		since = tagDate
	case len(h.Days) > 0:
		since = h.Days[0].Date
	default:
		return "-", 0, 0, 0
	}
	for _, d := range h.Days {
		if d.Date >= since {
			visitors += d.Visitors
			cloners += d.Cloners
			days++
		}
	}
	return since, visitors, cloners, days
}
