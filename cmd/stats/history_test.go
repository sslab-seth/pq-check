package main

import (
	"reflect"
	"testing"
)

func TestMerge(t *testing.T) {
	stored := history{Stars: 1, Days: []historyDay{
		{Date: "2026-12-01", Visitors: 4, Cloners: 2},
		{Date: "2026-12-02", Visitors: 3, Cloners: 1},
	}}
	tests := []struct {
		name          string
		views, clones []Day
		want          []historyDay
	}{
		{
			name:   "a day seen again is replaced, not added to",
			views:  []Day{{"2026-12-02", 5}},
			clones: []Day{{"2026-12-02", 2}},
			want:   []historyDay{{"2026-12-01", 4, 2}, {"2026-12-02", 5, 2}},
		},
		{
			name:  "views alone keep the stored cloners",
			views: []Day{{"2026-12-01", 6}},
			want:  []historyDay{{"2026-12-01", 6, 2}, {"2026-12-02", 3, 1}},
		},
		{
			name:   "clones alone keep the stored visitors",
			clones: []Day{{"2026-12-01", 7}},
			want:   []historyDay{{"2026-12-01", 4, 7}, {"2026-12-02", 3, 1}},
		},
		{
			name:   "new days are added in date order",
			views:  []Day{{"2026-12-03", 1}, {"2026-11-30", 2}},
			clones: []Day{{"2026-12-04", 1}},
			want: []historyDay{
				{"2026-11-30", 2, 0}, {"2026-12-01", 4, 2}, {"2026-12-02", 3, 1},
				{"2026-12-03", 1, 0}, {"2026-12-04", 0, 1},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := merge(stored, tt.views, tt.clones, RepoInfo{Stars: 9})
			if got.Stars != 9 {
				t.Errorf("stars = %d, want 9", got.Stars)
			}
			if !reflect.DeepEqual(got.Days, tt.want) {
				t.Errorf("days = %v, want %v", got.Days, tt.want)
			}
		})
	}
}

func TestSummarizeSince(t *testing.T) {
	h := history{Days: []historyDay{{"2026-12-01", 1, 1}, {"2026-12-02", 2, 0}, {"2026-12-03", 4, 1}}}
	tests := []struct {
		name                    string
		h                       history
		tagDate                 string
		tagOK                   bool
		since                   string
		visitors, cloners, days int
	}{
		{"no tag counts from the first day", h, "", false, "2026-12-01", 7, 2, 3},
		{"tag counts from its date", h, "2026-12-02", true, "2026-12-02", 6, 1, 2},
		{"tag after every day counts nothing", h, "2026-12-09", true, "2026-12-09", 0, 0, 0},
		{"nothing recorded", history{}, "", false, "-", 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			since, v, c, d := summarize(tt.h, tt.tagDate, tt.tagOK)
			if since != tt.since || v != tt.visitors || c != tt.cloners || d != tt.days {
				t.Errorf("summarize = %q %d %d %d, want %q %d %d %d", since, v, c, d, tt.since, tt.visitors, tt.cloners, tt.days)
			}
		})
	}
}
