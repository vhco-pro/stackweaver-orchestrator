// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"
	"time"
)

// The line about a refused job is written once an hour while the job lasts, for each job apart.
func TestHourlyLog(t *testing.T) {
	l := hourlyLog{last: map[string]time.Time{}}
	start := time.Now()
	for _, step := range []struct {
		id    string
		after time.Duration
		want  bool
	}{{"a", 0, true}, {"a", time.Minute, false}, {"b", time.Minute, true}, {"a", time.Hour, true}, {"a", 90 * time.Minute, false}, {"b", 2 * time.Hour, true}} {
		if got := l.due(step.id, start.Add(step.after)); got != step.want {
			t.Errorf("%s after %s: due = %t, want %t", step.id, step.after, got, step.want)
		}
	}
}
