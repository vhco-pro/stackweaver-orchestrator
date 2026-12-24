// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package logarchive copies the logs of ended run phases to object storage when their completion did
// not: the run ended without a completion report, or object storage failed at that moment. Until then
// such a log is only in Redis, which keeps it for a day.
package logarchive

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

const (
	// Interval is how often the sweeper runs.
	Interval = time.Minute
	// settle is how long after a phase ended its completion is left to archive the log itself.
	settle = 2 * time.Minute
	// maxTimeouts is how many copies in a row may time out before a sweep leaves the rest to the next.
	maxTimeouts = 3
	// lookupBatch is how many runs one query reads.
	lookupBatch = 500
)

// endedStatuses are the statuses in which a run has no phase left that writes output.
var endedStatuses = []models.RunStatus{
	models.RunStatusApplied, models.RunStatusErrored, models.RunStatusCancelled,
	models.RunStatusPlannedAndFinished, models.RunStatusDiscarded, models.RunStatusForceCanceled,
}

// Sweeper archives the logs that are still only in Redis.
type Sweeper struct {
	DB    *gorm.DB
	Logs  *logbuffer.RedisLogBuffer
	Store storage.Client
}

// Sweep copies every live log whose phase has ended and that object storage does not hold. A log that
// cannot be copied does not keep the others from it, and is tried again by the next sweep.
func (s *Sweeper) Sweep(ctx context.Context) error {
	logs, err := s.Logs.Unarchived(ctx)
	if err != nil {
		return err
	}
	var errs []error
	timeouts := 0
	for batch := range slices.Chunk(logs, lookupBatch) {
		ended, err := s.ended(ctx, batch)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		for _, log := range ended {
			if ctx.Err() != nil {
				return errors.Join(append(errs, ctx.Err())...)
			}
			err := s.Logs.CopyUnended(ctx, log.RunID, log.Phase, s.Store)
			if err = errors.Join(err, RemoveOrphans(ctx, s.DB, s.Store, log.RunID, log.Phase)); err != nil {
				errs = append(errs, fmt.Errorf("archiving the %s log of %s: %w", log.Phase, log.RunID, err))
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				timeouts = 0
			} else if timeouts++; timeouts == maxTimeouts {
				return errors.Join(errs...)
			}
		}
	}
	return errors.Join(errs...)
}

// RemoveOrphans deletes the stored logs of a phase when its run is gone. The deletion of a run commits
// before it lists the run's objects, so a log that was stored while the run still exists is found by it,
// and one stored after is removed here.
func RemoveOrphans(ctx context.Context, db *gorm.DB, store storage.Client, runID, phase string) error {
	var runs int64
	if err := db.WithContext(ctx).Model(&models.Run{}).Where("id = ?", runID).Count(&runs).Error; err != nil {
		return fmt.Errorf("looking for the run of a stored log: %w", err)
	}
	if runs > 0 {
		return nil
	}
	var errs []error
	for _, key := range []string{models.RunLogKey(runID, phase), models.RunPartialLogKey(runID, phase)} {
		if err := store.Delete(ctx, key); err != nil && !errors.Is(err, storage.ErrNotFound) {
			errs = append(errs, fmt.Errorf("deleting the log of a run that is gone: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ended returns the logs whose phase ended at least settle ago. The log of a run that is gone is not
// among them: its archive would have nothing that deletes it.
func (s *Sweeper) ended(ctx context.Context, logs []logbuffer.LiveLog) ([]logbuffer.LiveLog, error) {
	ids := make([]string, len(logs))
	for i, log := range logs {
		ids[i] = log.RunID
	}
	var runs []models.Run
	if err := s.DB.WithContext(ctx).Select("id", "status", "plan_completed_at", "updated_at").Where("id IN ?", ids).Find(&runs).Error; err != nil {
		return nil, fmt.Errorf("reading the runs of the live logs: %w", err)
	}
	byID := make(map[string]*models.Run, len(runs))
	for i := range runs {
		byID[runs[i].ID] = &runs[i]
	}
	before := time.Now().Add(-settle)
	return slices.DeleteFunc(slices.Clone(logs), func(log logbuffer.LiveLog) bool {
		run := byID[log.RunID]
		return run == nil || !endedBefore(run, log.Phase, before)
	}), nil
}

// PhaseEnded reports whether a phase of the run is over. The executor of a cancelled run can still add
// the last lines to its log.
func PhaseEnded(run *models.Run, phase string) bool {
	switch {
	case slices.Contains(endedStatuses, run.Status):
		return true
	case phase == "plan":
		return run.PlanCompletedAt != nil
	default: // the tasks after an apply can hold the run for days
		return run.Status == models.RunStatusPostApplyRunning || run.Status == models.RunStatusPostApplyCompleted
	}
}

// endedBefore reports whether a phase of the run was over at the time given.
func endedBefore(run *models.Run, phase string, at time.Time) bool {
	if phase == "plan" && run.PlanCompletedAt != nil {
		return run.PlanCompletedAt.Before(at)
	}
	return PhaseEnded(run, phase) && run.UpdatedAt.Before(at)
}

// Start sweeps every Interval until ctx ends.
func (s *Sweeper) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
				logger.Warnf("Archiving run logs: %v", err)
			}
		}
	}()
}
