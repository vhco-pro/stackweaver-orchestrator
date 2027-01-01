// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package storageusage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

const storageMeasureLock = "stackweaver.storage_measurer"

// Reporter receives storage measurement events in addition to the API's logs.
type Reporter interface {
	MeasureFailed(kind string)
	OldestSnapshot(age time.Duration)
}

// Measurer publishes periodic snapshots and sizes stored objects on a single API replica.
type Measurer struct {
	open     func() (*gorm.DB, error)
	sizer    *Sizer
	interval time.Duration
	reporter Reporter
}

// NewMeasurer takes an opener for a pool that the measurer owns and closes after each pass.
func NewMeasurer(open func() (*gorm.DB, error), store storage.Client, interval time.Duration) *Measurer {
	return &Measurer{open: open, sizer: NewSizer(nil, store), interval: interval}
}

// SetReporter attaches an optional reporter before the measurer starts.
func (m *Measurer) SetReporter(reporter Reporter) {
	m.reporter = reporter
}

// Start runs a pass immediately and then every interval until ctx ends.
func (m *Measurer) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if err := m.Run(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) {
				logger.Errorf("Measuring organization storage: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// Run sizes stored objects before measuring the oldest snapshots first. The same session holds
// the lock through both phases, and sizing runs outside of the measurement transactions.
func (m *Measurer) Run(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, m.interval)
	defer cancel()

	db, err := m.open()
	if err != nil {
		return fmt.Errorf("opening the storage measurer connection: %w", err)
	}
	pool, err := db.DB()
	if err != nil {
		return fmt.Errorf("getting the storage measurer pool: %w", err)
	}
	defer func() { _ = pool.Close() }()
	pool.SetMaxOpenConns(1)
	return m.run(ctx, db)
}

func (m *Measurer) run(ctx context.Context, db *gorm.DB) error {
	return db.WithContext(ctx).Connection(func(pinned *gorm.DB) (err error) {
		sqlConn := pinned.Statement.ConnPool.(*sql.Conn)
		// Discard the session so its statement timeout and any lock whose acquisition or release
		// was interrupted cannot reach another database caller.
		defer func() { _ = sqlConn.Raw(func(any) error { return driver.ErrBadConn }) }()
		if _, err := sqlConn.ExecContext(ctx, "SET statement_timeout = '60s'"); err != nil {
			return fmt.Errorf("setting the storage measurer statement timeout: %w", err)
		}

		var locked bool
		if err := sqlConn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, storageMeasureLock).Scan(&locked); err != nil {
			return fmt.Errorf("taking the storage measurer lock: %w", err)
		}
		if !locked {
			return nil
		}
		defer func() {
			if unlockErr := unlockStorageMeasure(ctx, sqlConn); unlockErr != nil {
				err = errors.Join(err, unlockErr)
			}
		}()

		conn := pinned.Session(&gorm.Session{NewDB: true})
		var oldest *time.Time
		if err := conn.Raw("SELECT MIN(measured_at) FROM organization_storage_snapshots").Row().Scan(&oldest); err != nil {
			return fmt.Errorf("reading the oldest storage snapshot: %w", err)
		}
		m.reportOldestSnapshot(time.Now(), oldest)

		// Reserve time to publish snapshots even when the backlog takes several passes to size.
		sizingCtx, stopSizing := context.WithTimeout(ctx, m.interval/2)
		defer stopSizing()
		failed := make(map[uuid.UUID]struct{})
		sizer := *m.sizer
		sizer.db = conn
		sizer.listingFailed = func(id uuid.UUID) {
			if _, seen := failed[id]; !seen {
				failed[id] = struct{}{}
				if m.reporter != nil && ctx.Err() == nil {
					m.reporter.MeasureFailed("snapshot")
				}
			}
		}
		sizingErr := sizer.run(ctx, sizingCtx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sizingErr != nil && !errors.Is(sizingErr, sizingCtx.Err()) {
			logReporter{logger.Get().With("error", sizingErr)}.MeasureFailed("snapshot")
			if m.reporter != nil {
				m.reporter.MeasureFailed("snapshot")
			}
		}
		// A failed prefix listing or an interrupted sizing pass can leave sizes unknown.
		// Check the bucket before deciding whether to preserve those snapshots.
		var storageUnavailable bool
		if len(failed) != 0 || sizingErr != nil || sizingCtx.Err() != nil {
			storageUnavailable = CheckAvailability(ctx, sizer.store, logger.Get()) != nil
			// A failed prefix listing already counted this outage.
			if storageUnavailable && len(failed) == 0 && m.reporter != nil {
				m.reporter.MeasureFailed("snapshot")
			}
		}
		return m.measureOrganizations(ctx, conn, failed, storageUnavailable)
	})
}

// CheckAvailability verifies that the bucket can serve a listing without scanning it and logs failures.
func CheckAvailability(ctx context.Context, store storage.Client, log *slog.Logger) error {
	var err error
	if store == nil {
		err = errors.New("no storage client")
	} else {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		firstPage := errors.New("finished checking the first listing page")
		err = store.ListPages(probeCtx, "", func([]storage.ObjectInfo) error { return firstPage })
		if errors.Is(err, firstPage) {
			return nil
		}
	}
	if err != nil {
		log.ErrorContext(ctx, "Checking object storage availability for measurement", "error", err)
	}
	return err
}

func unlockStorageMeasure(parent context.Context, conn *sql.Conn) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	var unlocked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, storageMeasureLock).Scan(&unlocked); err != nil {
		return fmt.Errorf("releasing the storage measurer lock: %w", err)
	}
	if !unlocked {
		return errors.New("releasing the storage measurer lock: the session no longer holds it")
	}
	return nil
}

func (m *Measurer) measureOrganizations(ctx context.Context, conn *gorm.DB, failed map[uuid.UUID]struct{}, storageUnavailable bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var organizations []uuid.UUID
	if err := conn.Table("organizations o").
		Joins("LEFT JOIN organization_storage_snapshots s ON s.organization_id = o.id").
		Order("s.measured_at ASC NULLS FIRST, o.id").Pluck("o.id", &organizations).Error; err != nil {
		return fmt.Errorf("listing organizations for storage measurement: %w", err)
	}
	for _, id := range organizations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, sizingFailed := failed[id]; storageUnavailable && sizingFailed {
			continue
		}
		var check func(*gorm.DB) (bool, error)
		if storageUnavailable {
			check = func(tx *gorm.DB) (bool, error) {
				return StorageBacklogClear(tx, id)
			}
		}
		if _, err := repository.MeasureOrganizationStorageIf(ctx, conn, id, check); err != nil && ctx.Err() == nil {
			m.reportMeasurementError(id, err)
		}
	}
	return ctx.Err()
}

// StorageBacklogClear checks whether every resource eligible for sizing at the
// measurement's transaction timestamp has a recorded size.
func StorageBacklogClear(tx *gorm.DB, id uuid.UUID) (bool, error) {
	var measuredAt time.Time
	if err := tx.Raw("SELECT transaction_timestamp()").Row().Scan(&measuredAt); err != nil {
		return false, fmt.Errorf("reading the storage measurement timestamp: %w", err)
	}
	backlog := unsizedResources(tx, measuredAt.Add(-sizeFinalAge)).Select("1").
		Where("p.organization_id = ?", id)
	var clear bool
	if err := tx.Raw("SELECT NOT EXISTS (?)", backlog).Row().Scan(&clear); err != nil {
		return false, fmt.Errorf("checking the eligible storage backlog: %w", err)
	}
	return clear, nil
}

func (m *Measurer) reportMeasurementError(id uuid.UUID, err error) {
	kind := "snapshot"
	if measureErr, ok := errors.AsType[*repository.StorageMeasureError](err); ok {
		kind = measureErr.Kind
	}
	logReporter{logger.Get().With("organization_id", id, "error", err)}.MeasureFailed(kind)
	if m.reporter != nil {
		m.reporter.MeasureFailed(kind)
	}
}

func (m *Measurer) reportOldestSnapshot(now time.Time, oldest *time.Time) {
	var age time.Duration
	if oldest != nil {
		age = max(0, now.Sub(*oldest))
	}
	logReporter{logger.Get()}.OldestSnapshot(age)
	if m.reporter != nil {
		m.reporter.OldestSnapshot(age)
	}
}

type logReporter struct {
	log *slog.Logger
}

func (r logReporter) MeasureFailed(kind string) {
	r.log.Error("Measuring organization storage", "kind", kind)
}

func (r logReporter) OldestSnapshot(age time.Duration) {
	r.log.Info("Oldest organization storage snapshot", "age", age)
}
