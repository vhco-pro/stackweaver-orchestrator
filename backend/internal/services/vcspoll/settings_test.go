// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"testing"
	"time"
)

func TestSettingsFrom(t *testing.T) {
	for _, tc := range []struct {
		polling, interval string
		want              Settings
	}{
		{"", "", Settings{true, time.Minute}},
		{"enabled", "2m", Settings{true, 2 * time.Minute}},
		{"disabled", "", Settings{false, time.Minute}},
		{" Disabled ", "30s", Settings{false, 30 * time.Second}},
		{"off", "", Settings{true, time.Minute}},
		{"", "29s", Settings{true, 30 * time.Second}},
		{"", "-5m", Settings{true, 30 * time.Second}},
		{"", "often", Settings{true, time.Minute}},
	} {
		got := SettingsFrom(func(name string) string {
			return map[string]string{"STACKWEAVER_VCS_POLLING": tc.polling, "STACKWEAVER_VCS_POLL_INTERVAL": tc.interval}[name]
		})
		if got != tc.want {
			t.Errorf("polling %q, interval %q: %+v, want %+v", tc.polling, tc.interval, got, tc.want)
		}
	}
}
