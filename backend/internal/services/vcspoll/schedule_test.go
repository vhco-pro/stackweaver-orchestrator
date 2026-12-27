// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

var noon = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func TestNextDoublesUpToThirtyMinutes(t *testing.T) {
	for i, want := range []time.Duration{60, 120, 240, 480, 960, 1800, 1800} {
		want *= time.Second
		early, late := next(noon, time.Minute, i+1, nil, 0).Sub(noon), next(noon, time.Minute, i+1, nil, 1).Sub(noon)
		if want == maxBackoff {
			if late != maxBackoff || early < maxBackoff*9/10 {
				t.Errorf("failure %d: %s to %s, want at most %s", i+1, early, late, maxBackoff)
			}
			continue
		}
		if early != want*9/10 || late != want*11/10 {
			t.Errorf("failure %d: %s to %s, want %s within 10 percent", i+1, early, late, want)
		}
	}
	if got := next(noon, time.Minute, 1000, nil, 0.5).Sub(noon); got != maxBackoff {
		t.Errorf("failure 1000: %s, want %s", got, maxBackoff)
	}
}

func TestNextWaitsLongerWhileWebhooksArrive(t *testing.T) {
	ago := func(d time.Duration) *time.Time { at := noon.Add(-d); return &at }
	for _, tc := range []struct {
		name     string
		interval time.Duration
		webhook  *time.Time
		want     time.Duration
	}{
		{"no webhook", time.Minute, nil, time.Minute},
		{"a recent webhook", time.Minute, ago(23 * time.Hour), 5 * time.Minute},
		{"an old webhook", time.Minute, ago(25 * time.Hour), time.Minute},
		{"a longer interval", time.Hour, ago(time.Hour), time.Hour},
	} {
		if got := next(noon, tc.interval, 0, tc.webhook, 0).Sub(noon); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestHeldUntil(t *testing.T) {
	budget := func(remaining int, reset time.Duration) *models.VCSConnectionHealth {
		limit, at := 5000, noon.Add(reset)
		return &models.VCSConnectionHealth{RateLimit: &limit, RateRemaining: &remaining, RateResetAt: &at}
	}
	asked := func(h *models.VCSConnectionHealth, wait time.Duration) *models.VCSConnectionHealth {
		at := noon.Add(wait)
		h.PollHoldUntil = &at
		return h
	}
	for _, tc := range []struct {
		name   string
		health *models.VCSConnectionHealth
		want   time.Duration // 0 for not held
	}{
		{"nothing known", nil, 0},
		{"no budget reported", &models.VCSConnectionHealth{}, 0},
		{"above a tenth", budget(501, time.Hour), 0},
		{"a tenth left", budget(500, time.Hour), time.Hour},
		{"already reset", budget(0, -time.Second), 0},
		{"asked to wait", asked(&models.VCSConnectionHealth{}, 2*time.Minute), 2 * time.Minute},
		{"the wait is over", asked(&models.VCSConnectionHealth{}, -time.Second), 0},
		{"asked to wait, budget later", asked(budget(0, time.Hour), 2*time.Minute), time.Hour},
		{"asked to wait, budget sooner", asked(budget(0, time.Minute), 2*time.Minute), 2 * time.Minute},
	} {
		got := heldUntil(noon, tc.health)
		if tc.want == 0 && !got.IsZero() || tc.want != 0 && !got.Equal(noon.Add(tc.want)) {
			t.Errorf("%s: held until %v, want %s", tc.name, got, tc.want)
		}
	}
}
