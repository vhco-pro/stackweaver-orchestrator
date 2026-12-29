// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"fmt"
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

// SettingsFrom reads STACKWEAVER_VCS_POLLING, enabled when unset, and
// STACKWEAVER_VCS_POLL_INTERVAL, a duration such as 90s that is raised to 30 seconds when shorter.
func SettingsFrom(lookupEnv func(string) (string, bool)) (Settings, error) {
	s := Settings{Enabled: true, Interval: defaultInterval}
	if v, set := lookupEnv("STACKWEAVER_VCS_POLLING"); set {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "enabled", "true", "1", "yes", "on":
		case "disabled", "false", "0", "no", "off":
			s.Enabled = false
		default:
			return Settings{}, fmt.Errorf("STACKWEAVER_VCS_POLLING is %q, use enabled, true, 1, yes, on to turn polling on or disabled, false, 0, no, off to turn it off", v)
		}
	}
	rawInterval, _ := lookupEnv("STACKWEAVER_VCS_POLL_INTERVAL")
	if v := strings.TrimSpace(rawInterval); v != "" {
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
	return s, nil
}
