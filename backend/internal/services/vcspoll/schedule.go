// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcspoll

import (
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

const (
	// webhookInterval replaces a shorter interval while a connection's webhooks arrive: polls then
	// only cover a lost delivery. They count as arriving for webhookWindow after the last one.
	webhookInterval = 5 * time.Minute
	webhookWindow   = 24 * time.Hour
	// maxBackoff caps the wait after repeated failures.
	maxBackoff = 30 * time.Minute
)

// next is when a target is due again after a poll that ended its failures in a row at failures, 0
// for a success. jitter, from 0 to 1, spreads the targets that failed together by 10 percent either
// way.
func next(now time.Time, interval time.Duration, failures int, lastWebhook *time.Time, jitter float64) time.Time {
	if failures == 0 {
		if lastWebhook != nil && now.Sub(*lastWebhook) < webhookWindow {
			interval = max(interval, webhookInterval)
		}
		return now.Add(interval)
	}
	wait := interval
	for range failures - 1 {
		if wait >= maxBackoff {
			break
		}
		wait *= 2
	}
	wait = time.Duration(float64(wait) * (0.9 + 0.2*jitter))
	return now.Add(min(wait, maxBackoff))
}

// heldUntil is when a connection may be called again, or zero when it may be called now: a
// provider's Retry-After, or the reset of a rate budget with at most a tenth left, which stays
// reserved for what people do.
func heldUntil(now time.Time, health *models.VCSConnectionHealth) (until time.Time) {
	if health == nil {
		return time.Time{}
	}
	hold := func(at *time.Time) {
		if at != nil && at.After(now) && at.After(until) {
			until = *at
		}
	}
	hold(health.PollHoldUntil)
	if models.LowVCSBudget(health.RateLimit, health.RateRemaining) {
		hold(health.RateResetAt)
	}
	return until
}
