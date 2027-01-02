// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package usage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const (
	reconcileInterval = 10 * time.Minute
	reconcileLockKey  = "stackweaver.usage_reconciler"
	retentionBatch    = 1000
)

// Reporter counts executions closed by the reconciler.
type Reporter interface {
	ReconcilerClosed(kind string)
}

type countingReporter struct {
	log   *slog.Logger
	total atomic.Int64
}

func (r *countingReporter) ReconcilerClosed(kind string) {
	r.log.Info("Counted a reconciled usage execution", "kind", kind, "total", r.total.Add(1))
}

// Reconciler closes execution records that have lost their claims and prunes old history.
type Reconciler struct {
	db       *gorm.DB
	log      *slog.Logger
	reporter Reporter
}

func NewReconciler(db *gorm.DB, log *slog.Logger, reporter Reporter) *Reconciler {
	if reporter == nil {
		reporter = &countingReporter{log: log}
	}
	return &Reconciler{db: db, log: log, reporter: reporter}
}

// Run reconciles at startup and every ten minutes until the API shuts down.
func (r *Reconciler) Run(ctx context.Context) {
	ticker := time.NewTicker(reconcileInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := r.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
			r.log.Error("Reconciling usage executions", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ReconcileOnce skips the pass when another API replica holds the session lock.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	return r.db.WithContext(ctx).Connection(func(pinned *gorm.DB) (err error) {
		sqlConn := pinned.Statement.ConnPool.(*sql.Conn)
		conn := pinned.Session(&gorm.Session{NewDB: true})
		var locked bool
		if err := sqlConn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, reconcileLockKey).Scan(&locked); err != nil {
			// Cancellation can leave lock acquisition uncertain. Close the physical session.
			discardConnection(sqlConn)
			return fmt.Errorf("taking the usage reconciler lock: %w", err)
		}
		if !locked {
			return nil
		}
		defer func() {
			if unlockErr := unlockReconciler(ctx, sqlConn); unlockErr != nil {
				discardConnection(sqlConn)
				err = errors.Join(err, unlockErr)
			}
		}()

		if err := r.closeAbandoned(conn); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return pruneExpired(conn)
	})
}

func unlockReconciler(ctx context.Context, conn *sql.Conn) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var unlocked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, reconcileLockKey).Scan(&unlocked); err != nil {
		return fmt.Errorf("releasing the usage reconciler lock: %w", err)
	}
	if !unlocked {
		return errors.New("releasing the usage reconciler lock: the session no longer holds it")
	}
	return nil
}

func discardConnection(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

func (r *Reconciler) closeAbandoned(db *gorm.DB) error {
	var closed []struct {
		Kind    string
		WorkID  string
		Attempt int
	}
	err := db.Raw(`
		UPDATE usage_executions AS u
		SET ended_at = clock_timestamp(), closed_by = 'reconciler'
		WHERE u.ended_at IS NULL AND CASE
			WHEN u.kind IN ('plan', 'apply') THEN NOT EXISTS (
				SELECT FROM runs r WHERE r.id = u.work_id AND r.attempt = u.attempt
				AND r.runner_id IS NOT NULL AND r.dispatched_at IS NOT NULL AND `+repository.LiveScopeSQL("runs", "r")+`
				AND r.claimed_phase = u.kind AND r.status = CASE u.kind WHEN 'plan' THEN ? ELSE ? END
			)
			WHEN u.kind = 'ansible_job' THEN NOT EXISTS (
				SELECT FROM ansible_jobs j WHERE j.id = u.work_id::uuid AND j.attempt = u.attempt
				AND j.runner_id IS NOT NULL AND j.status = ? AND `+repository.LiveScopeSQL("ansible_jobs", "j")+`
			)
			WHEN u.kind = 'sync' THEN NOT EXISTS (
				SELECT FROM work_items w WHERE w.id = u.work_id AND w.attempt = u.attempt
				AND w.runner_id IS NOT NULL AND w.status = ? AND `+repository.LiveScopeSQL("work_items", "w")+`
			)
			ELSE FALSE
		END
		RETURNING u.kind, u.work_id, u.attempt
	`, models.RunStatusPlanning, models.RunStatusApplying, models.AnsibleJobStatusRunning, models.WorkItemStatusRunning).
		Scan(&closed).Error
	if err != nil {
		return fmt.Errorf("closing usage executions with no active claim: %w", err)
	}
	for _, execution := range closed {
		r.log.Error("Closed a usage execution whose work no longer holds its claim",
			"kind", execution.Kind, "work_id", execution.WorkID, "attempt", execution.Attempt)
		r.reporter.ReconcilerClosed(execution.Kind)
	}
	return nil
}

func pruneExpired(db *gorm.DB) error {
	for {
		result := db.Exec(`
			DELETE FROM usage_executions
			WHERE (kind, work_id, attempt) IN (
				SELECT kind, work_id, attempt FROM usage_executions
				WHERE ended_at < (now() AT TIME ZONE 'UTC' - interval '13 months') AT TIME ZONE 'UTC'
				ORDER BY ended_at, kind, work_id, attempt
				LIMIT ?
			)
		`, retentionBatch)
		if result.Error != nil {
			return fmt.Errorf("pruning expired usage executions: %w", result.Error)
		}
		if result.RowsAffected < retentionBatch {
			return nil
		}
	}
}
