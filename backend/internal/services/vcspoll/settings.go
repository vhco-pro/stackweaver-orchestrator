// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"strings"
	"time"

	"github.com/michielvha/logger"
)

const (
	defaultInterval = 60 * time.Second
	minInterval     = 30 * time.Second
)

// Settings are the operator's choices for polling.
type Settings struct {
	// Enabled is false when the installation only relies on webhooks. Poll targets still follow the
	// resources then, and webhooks still move checkpoints.
	Enabled bool
	// Interval is the time between two polls of a repository.
	Interval time.Duration
}

// SettingsFrom reads STACKWEAVER_VCS_POLLING, enabled unless it is "disabled", and
// STACKWEAVER_VCS_POLL_INTERVAL, a duration such as 90s that is raised to 30 seconds when shorter.
func SettingsFrom(getenv func(string) string) Settings {
	s := Settings{Enabled: true, Interval: defaultInterval}
	switch v := strings.ToLower(strings.TrimSpace(getenv("STACKWEAVER_VCS_POLLING"))); v {
	case "", "enabled":
	case "disabled":
		s.Enabled = false
	default:
		logger.Warnf(`STACKWEAVER_VCS_POLLING is %q, want "enabled" or "disabled"; polling stays enabled`, v)
	}
	if v := strings.TrimSpace(getenv("STACKWEAVER_VCS_POLL_INTERVAL")); v != "" {
		switch d, err := time.ParseDuration(v); {
		case err != nil:
			logger.Warnf("STACKWEAVER_VCS_POLL_INTERVAL is %q, want a duration such as 60s; using %s", v, s.Interval)
		case d < minInterval:
			logger.Warnf("STACKWEAVER_VCS_POLL_INTERVAL is %s; using the least allowed, %s", d, minInterval)
			s.Interval = minInterval
		default:
			s.Interval = d
		}
	}
	return s
}
