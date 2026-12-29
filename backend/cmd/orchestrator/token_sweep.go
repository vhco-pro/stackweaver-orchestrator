// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
)

const (
	// jobTokenRetention is how long an ended job token keeps its row. Until then an executor that
	// presents it is told its token was revoked and stops; afterwards the token is merely unknown,
	// which is refused as well. Every job ends long before.
	jobTokenRetention = 7 * 24 * time.Hour
	// jobTokenSweepInterval is how often ended job tokens past their retention are deleted.
	jobTokenSweepInterval = time.Hour
)

// runJobTokenSweep deletes ended job tokens past their retention, at start and then every
// jobTokenSweepInterval, until ctx ends. Every job adds tokens and every token request reads the
// table, so it must not keep them for good. Several orchestrators may sweep at once.
func runJobTokenSweep(ctx context.Context, keys *repository.APIKeyRepository, reporter *progress.Reporter) {
	ticker := time.NewTicker(jobTokenSweepInterval)
	defer ticker.Stop()
	ctx = progress.WithReporter(ctx, func() { reporter.Report(time.Now()) })
	for {
		reporter.Start(time.Now())
		n, err := keys.DeleteExpiredJobTokens(ctx, time.Now().Add(-jobTokenRetention))
		if n > 0 {
			logger.Infof("Deleted %d ended job token(s)", n)
		}
		if err != nil && ctx.Err() == nil {
			logger.Errorf("Error deleting ended job tokens: %v", err)
		}
		reporter.Finish(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
