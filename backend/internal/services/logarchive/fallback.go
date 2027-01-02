// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package logarchive

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// CancelMarker follows the interrupted engine's last output.
const CancelMarker = "Stackweaver: the run was canceled."

// JobCancelMarker is the last event of an Ansible job canceled while it ran.
const JobCancelMarker = "Stackweaver: the job was canceled."

const fallbackPrefix = "pending-run-logs/"

// SealTimeout bounds a fallback seal while it holds the phase's database lock.
const SealTimeout = 15 * time.Second

func fallbackKey(runID, phase string) string {
	return fallbackPrefix + runID + "/" + phase
}

// TrackFallback makes an unsealed phase discoverable even if both Redis and
// the replica writing the log are gone by the time its run ends.
func TrackFallback(ctx context.Context, store storage.Client, runID, phase string) error {
	if err := store.Put(ctx, fallbackKey(runID, phase), nil); err != nil {
		return fmt.Errorf("tracking the fallback phase log: %w", err)
	}
	return nil
}

// WithPhaseLock orders store selection, fallback writes and sealing across replicas.
func WithPhaseLock(ctx context.Context, db *gorm.DB, runID, phase string, write func(*gorm.DB) error) error {
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "run phase log:"+runID+":"+phase).Error; err != nil {
			return fmt.Errorf("locking the phase log: %w", err)
		}
		return write(tx)
	})
}

// SealFallback publishes the tail before removing the pending entry. A failed
// seal leaves the entry for the next sweep.
func SealFallback(ctx context.Context, store storage.Client, runID, phase string, canceled bool) error {
	var marker string
	if canceled {
		marker = "\n" + CancelMarker + "\n"
	}
	if err := logbuffer.FinalizeStorageLogWithMarker(ctx, store, runID, phase, marker); err != nil {
		return err
	}
	if err := store.Delete(ctx, fallbackKey(runID, phase)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return fmt.Errorf("removing the pending fallback log entry: %w", err)
	}
	return nil
}

func (s *Sweeper) sweepFallback(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, maxTimeouts*SealTimeout)
	defer cancel()
	var errs []error
	timeouts := 0
	before := time.Now().Add(-settle)
	err := s.Store.ListPages(ctx, fallbackPrefix, func(objects []storage.ObjectInfo) error {
		for _, object := range objects {
			if err := ctx.Err(); err != nil {
				return err
			}
			runID, phase, ok := strings.Cut(strings.TrimPrefix(object.Key, fallbackPrefix), "/")
			if !ok || (phase != "plan" && phase != "apply") {
				continue
			}
			sealCtx, cancel := context.WithTimeout(ctx, SealTimeout)
			err := WithPhaseLock(sealCtx, s.DB, runID, phase, func(tx *gorm.DB) error {
				var run models.Run
				err := tx.Select("id", "status", "plan_completed_at", "updated_at", "claimed_phase", "error_message").
					Take(&run, "id = ?", runID).Error
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return RemoveOrphans(sealCtx, tx, s.Store, runID, phase)
				}
				if err != nil {
					return fmt.Errorf("reading the run of the fallback log: %w", err)
				}
				if !endedBefore(&run, phase, before) || (phase == "apply" && run.ErrorMessage == repository.LostDuringApply) {
					// A lost apply can be requeued under this same phase log.
					return nil
				}
				// Tracking is written before the first chunk. If that chunk
				// never landed, drop the entry without creating a log.
				info, err := s.Store.Stat(sealCtx, models.RunLogKey(runID, phase))
				if err != nil && !errors.Is(err, storage.ErrNotFound) {
					return fmt.Errorf("checking the fallback log: %w", err)
				}
				canceled := info.Size > 0 && run.Status == models.RunStatusCancelled && run.ClaimedPhase == phase
				return SealFallback(sealCtx, s.Store, runID, phase, canceled)
			})
			cancel()
			if err == nil {
				timeouts = 0
				continue
			}
			err = fmt.Errorf("sealing the %s fallback log of %s: %w", phase, runID, err)
			if !errors.Is(err, context.DeadlineExceeded) {
				timeouts = 0
			} else if timeouts++; timeouts == maxTimeouts {
				return err
			}
			errs = append(errs, err)
		}
		return nil
	})
	return errors.Join(append(errs, err)...)
}
