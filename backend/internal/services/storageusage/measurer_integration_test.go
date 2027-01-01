// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package storageusage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestMeasurer_OneReplicaAndNoWaiting(t *testing.T) {
	for _, phase := range []string{"snapshot write", "storage listing"} {
		t.Run("paused "+phase, func(t *testing.T) {
			f := newSizingFixture(t)
			measureDB, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), nil)
			if err != nil {
				t.Fatal(err)
			}
			measurePool, err := measureDB.DB()
			if err != nil {
				t.Fatal(err)
			}
			scopeStoragePass(t, measureDB, f)
			scopeStoragePass(t, f.db, f)
			ended := f.run(models.RunStatusApplied, "2 days")

			paused := make(chan int)
			pause := func(ctx context.Context, conn gorm.ConnPool) error {
				var pid int
				if err := conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					return err
				}
				select {
				case paused <- pid:
				case <-ctx.Done():
					return ctx.Err()
				}
				<-ctx.Done()
				return ctx.Err()
			}
			store := &listingOverride{Client: f.store, list: f.store.List}
			var snapshotRows int64
			switch phase {
			case "snapshot write":
				if err := measureDB.Callback().Create().After("gorm:create").Before("gorm:commit_or_rollback_transaction").
					Register("storageusage:pause_snapshot", func(tx *gorm.DB) {
						if snapshot, ok := tx.Statement.Dest.(*models.OrganizationStorageSnapshot); ok && snapshot.OrganizationID == f.org.ID {
							snapshotRows = tx.RowsAffected
							_ = tx.AddError(pause(tx.Statement.Context, tx.Statement.ConnPool))
						}
					}); err != nil {
					t.Fatal(err)
				}
			case "storage listing":
				var conn gorm.ConnPool
				if err := measureDB.Callback().Query().After("gorm:query").Register("storageusage:observe_listing_conn", func(tx *gorm.DB) {
					if tx.Statement.TableExpr != nil && strings.Contains(tx.Statement.TableExpr.SQL, "AS resources") {
						conn = tx.Statement.ConnPool
					}
				}); err != nil {
					t.Fatal(err)
				}
				store.list = func(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
					if prefix == models.RunStoragePrefix(ended.ID) {
						return nil, pause(ctx, conn)
					}
					return f.store.List(ctx, prefix)
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			done := make(chan struct{})
			var passErr error
			go func() {
				defer close(done)
				passErr = NewMeasurer(func() (*gorm.DB, error) { return measureDB, nil }, store, time.Hour).Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			var pid int
			select {
			case pid = <-paused:
			case <-ctx.Done():
				t.Fatalf("%s was not reached", phase)
			}
			if phase == "snapshot write" && snapshotRows != 1 {
				t.Errorf("snapshot upsert affected %d rows before pausing, want 1", snapshotRows)
			}
			assertIndependentWrites(t, f, pid)
			assertStoragePassExcluded(t, f)
			if phase == "storage listing" {
				var transactionOpen bool
				if err := f.db.Raw("SELECT xact_start IS NOT NULL FROM pg_stat_activity WHERE pid = ?", pid).
					Row().Scan(&transactionOpen); err != nil {
					t.Fatal(err)
				}
				if transactionOpen {
					t.Fatal("measurer holds an open transaction across a storage listing")
				}
				pool, err := f.db.DB()
				if err != nil {
					t.Fatal(err)
				}
				pool.SetMaxOpenConns(2)
				tickCtx, stopTick := context.WithTimeout(t.Context(), 2*time.Second)
				defer stopTick()
				ran, err := repository.NewAnsibleScheduleRepository(f.db).RunWithTickLock(tickCtx, func(*gorm.DB) error {
					return f.db.WithContext(tickCtx).Exec("SELECT 1").Error
				})
				if err != nil || !ran {
					t.Fatalf("scheduler tick during storage listing on a two-connection pool: ran = %t, error = %v", ran, err)
				}
			}

			cancel()
			<-done
			if !errors.Is(passErr, context.Canceled) {
				t.Fatalf("cancelled pass error = %v, want context cancellation", passErr)
			}
			if conn, err := measurePool.Conn(t.Context()); err == nil {
				_ = conn.Close()
				t.Error("storage measure pool is open after the cancelled pass")
			}
			var locked bool
			if err := f.db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND granted AND ((classid::bigint << 32) | objid::bigint) =
				hashtextextended('stackweaver.storage_measurer', 0))`).Scan(&locked).Error; err != nil {
				t.Fatal(err)
			}
			if locked {
				t.Fatal("storage measurement lock is held after the cancelled pass")
			}
		})
	}

	t.Run("oldest first", func(t *testing.T) {
		oldest := newSizingFixture(t)
		newer := newSizingFixture(t)
		scopeStoragePass(t, oldest.db, oldest, newer)
		for _, fixture := range []*sizingFixture{oldest, newer} {
			if _, err := repository.MeasureOrganizationStorage(t.Context(), fixture.db, fixture.org.ID); err != nil {
				t.Fatal(err)
			}
		}
		// Force the order independently of the order in which the fixtures were created.
		for _, item := range []struct {
			org uuid.UUID
			age string
		}{{oldest.org.ID, "3 hours"}, {newer.org.ID, "1 hour"}} {
			if err := oldest.db.Model(&models.OrganizationStorageSnapshot{}).
				Where("organization_id = ?", item.org).
				UpdateColumn("measured_at", gorm.Expr("now() - CAST(? AS interval)", item.age)).Error; err != nil {
				t.Fatal(err)
			}
		}
		var order []uuid.UUID
		if err := oldest.db.Callback().Create().Before("gorm:create").Register("storageusage:observe_order", func(tx *gorm.DB) {
			if row, ok := tx.Statement.Dest.(*models.OrganizationStorageSnapshot); ok &&
				(row.OrganizationID == oldest.org.ID || row.OrganizationID == newer.org.ID) {
				order = append(order, row.OrganizationID)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := NewMeasurer(nil, oldest.store, time.Hour).run(t.Context(), oldest.db); err != nil {
			t.Fatal(err)
		}
		if len(order) != 2 || order[0] != oldest.org.ID || order[1] != newer.org.ID {
			t.Fatalf("measurement order = %v, want %v then %v", order, oldest.org.ID, newer.org.ID)
		}
	})

	t.Run("5000 resources are paged and rate limited", func(t *testing.T) {
		f := newSizingFixture(t)
		scopeStoragePass(t, f.db, f)
		versions := make([]models.ConfigurationVersion, 5000)
		for i := range versions {
			versions[i] = models.ConfigurationVersion{WorkspaceID: f.ws.ID, Status: models.ConfigurationVersionStatusUploaded}
		}
		if err := f.db.CreateInBatches(&versions, 500).Error; err != nil {
			t.Fatal(err)
		}
		ids := make([]string, len(versions))
		for i, version := range versions {
			ids[i] = version.ID
		}
		t.Cleanup(func() {
			if err := f.db.Unscoped().Delete(&models.ConfigurationVersion{}, "id IN ?", ids).Error; err != nil {
				t.Error(err)
			}
		})
		if err := f.db.Model(&models.ConfigurationVersion{}).Where("id IN ?", ids).
			UpdateColumn("updated_at", gorm.Expr("now() - interval '2 days'")).Error; err != nil {
			t.Fatal(err)
		}

		var pages int
		if err := f.db.Callback().Query().After("gorm:query").Register("storageusage:observe_page", func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "AS resources") && tx.RowsAffected > 0 {
				pages++
				if tx.RowsAffected > 500 {
					t.Errorf("query returned %d unsized resources, want at most 500", tx.RowsAffected)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		var listingTimes []time.Time
		store := &listingOverride{Client: f.store, list: func(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
			listingTimes = append(listingTimes, now)
			return f.store.List(ctx, prefix)
		}}
		measurer := NewMeasurer(nil, store, time.Hour)
		measurer.sizer.now = func() time.Time { return now }
		measurer.sizer.wait = func(_ context.Context, delay time.Duration) error {
			now = now.Add(delay)
			return nil
		}
		if err := measurer.run(t.Context(), f.db); err != nil {
			t.Fatal(err)
		}
		if pages != 10 || len(listingTimes) != len(versions) {
			t.Fatalf("sizer made %d pages and %d listings, want 10 and %d", pages, len(listingTimes), len(versions))
		}
		for i := 20; i < len(listingTimes); i++ {
			if elapsed := listingTimes[i].Sub(listingTimes[i-20]); elapsed < time.Second {
				t.Fatalf("21 listings in %s, want at least one second between those listings", elapsed)
			}
		}
	})
}

func TestMeasurer_KeepsSnapshotDuringStorageOutage(t *testing.T) {
	affected := newSizingFixture(t)
	sqlOnly := newSizingFixture(t)
	scopeStoragePass(t, sqlOnly.db, affected, sqlOnly)
	readSnapshot := func(f *sizingFixture) models.OrganizationStorageSnapshot {
		t.Helper()
		var snapshot models.OrganizationStorageSnapshot
		if err := f.db.Take(&snapshot, "organization_id = ?", f.org.ID).Error; err != nil {
			t.Fatal(err)
		}
		return snapshot
	}

	state := &models.StateVersion{WorkspaceID: affected.ws.ID, Size: 100}
	affected.create(state)
	sizedCV := sqlOnly.config(models.ConfigurationVersionStatusUploaded, "2 days")
	sqlOnlyPrefix := models.ConfigurationVersionStoragePrefix(sizedCV.ID)
	affected.put(sqlOnlyPrefix+"archive", "already sized configuration")
	sqlOnlyConfigBytes := affected.storedBytes(sqlOnlyPrefix)
	if err := NewMeasurer(nil, affected.store, time.Hour).run(t.Context(), sqlOnly.db); err != nil {
		t.Fatal(err)
	}
	before := readSnapshot(affected)
	sqlBefore := readSnapshot(sqlOnly)
	if before.TotalBytes != 100 || before.UnsizedCount != 0 || before.MeasuredAt == nil ||
		sqlBefore.TotalBytes != sqlOnlyConfigBytes || sqlBefore.UnsizedCount != 0 || sqlBefore.MeasuredAt == nil {
		t.Fatalf("unexpected initial snapshots: affected = %+v, SQL-only = %+v", before, sqlBefore)
	}
	unmeasured := newSizingFixture(t)
	scopeStoragePass(t, affected.db, affected, sqlOnly, unmeasured)

	affected.create(&models.StateVersion{WorkspaceID: affected.ws.ID, Version: 1, Size: 50})
	sqlOnly.create(&models.StateVersion{WorkspaceID: sqlOnly.ws.ID, Size: 70})
	cv := affected.config(models.ConfigurationVersionStatusUploaded, "2 days")
	run := affected.run(models.RunStatusApplied, "2 days")
	freshCV := unmeasured.config(models.ConfigurationVersionStatusUploaded, "2 days")
	key := models.ConfigurationVersionStoragePrefix(cv.ID) + "archive"
	affected.put(key, "configuration")
	configurationBytes := affected.storedBytes(models.ConfigurationVersionStoragePrefix(cv.ID))
	logBytes, artifactBytes := affected.putRunObjects(run)

	listed := make(map[string]int)
	broken := &listingOverride{Client: affected.store, list: func(_ context.Context, prefix string) ([]storage.ObjectInfo, error) {
		listed[prefix]++
		return nil, errors.New("storage is unreachable")
	}}
	broken.probe = func() error { return errors.New("storage is unreachable") }
	measurer := NewMeasurer(nil, broken, time.Hour)
	if err := measurer.run(t.Context(), affected.db); err != nil {
		t.Fatal(err)
	}
	if listed[sqlOnlyPrefix] != 0 {
		t.Error("outage pass tried to list a configuration with recorded bytes")
	}
	for _, prefix := range []string{
		models.ConfigurationVersionStoragePrefix(cv.ID),
		models.RunStoragePrefix(run.ID),
		models.ConfigurationVersionStoragePrefix(freshCV.ID),
	} {
		if listed[prefix] != 1 {
			t.Errorf("outage listed %s %d times, want one attempt", prefix, listed[prefix])
		}
	}
	for _, version := range []*models.ConfigurationVersion{cv, freshCV} {
		if row := readSizedRow[models.ConfigurationVersion](t, affected.db, version.ID); row.SizeBytes != nil {
			t.Errorf("failed listing set a size for %s", version.ID)
		}
	}
	if row := readSizedRow[models.Run](t, affected.db, run.ID); row.LogBytes != nil || row.ArtifactBytes != nil {
		t.Error("failed listing set a run size")
	}
	after := readSnapshot(affected)
	if after.TotalBytes != before.TotalBytes || after.StateBytes != before.StateBytes ||
		after.UnsizedCount != before.UnsizedCount || after.MeasuredAt == nil || !after.MeasuredAt.Equal(*before.MeasuredAt) {
		t.Errorf("outage changed snapshot: total = %d, measured at = %v, want %d at %v",
			after.TotalBytes, after.MeasuredAt, before.TotalBytes, before.MeasuredAt)
	}
	sqlAfter := readSnapshot(sqlOnly)
	if sqlAfter.TotalBytes != 70+sqlOnlyConfigBytes || sqlAfter.MeasuredAt == nil || !sqlAfter.MeasuredAt.After(*sqlBefore.MeasuredAt) {
		t.Errorf("SQL-only snapshot did not advance: %+v", sqlAfter)
	}
	var fresh models.OrganizationStorageSnapshot
	if err := unmeasured.db.Take(&fresh, "organization_id = ?", unmeasured.org.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("snapshot read for never-measured organization during outage returned %v, want row not found", err)
	}
	over, err := repository.StorageOverQuota(unmeasured.db, unmeasured.org.ID, 1)
	if err != nil || over {
		t.Errorf("never-measured organization: over quota = %t, error = %v", over, err)
	}

	// Newer work can exhaust the sizing budget before the failing prefixes are retried.
	if err := affected.db.Delete(state).Error; err != nil {
		t.Fatal(err)
	}
	newer := sqlOnly.config(models.ConfigurationVersionStatusUploaded, "25 hours")
	newerPrefix := models.ConfigurationVersionStoragePrefix(newer.ID)
	clear(listed)
	failedList := broken.list
	broken.list = func(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
		if prefix == newerPrefix {
			listed[prefix]++
			return affected.store.List(ctx, prefix)
		}
		return failedList(ctx, prefix)
	}
	measurer.interval = time.Second
	now := time.Now()
	measurer.sizer.now = func() time.Time { return now }
	measurer.sizer.wait = func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	if err := measurer.run(t.Context(), affected.db); err != nil {
		t.Fatal(err)
	}
	if listed[newerPrefix] != 1 || len(listed) != 1 {
		t.Fatalf("second pass listings = %v, want only %s", listed, newerPrefix)
	}
	after = readSnapshot(affected)
	if after.TotalBytes != before.TotalBytes || after.MeasuredAt == nil || !after.MeasuredAt.Equal(*before.MeasuredAt) {
		t.Errorf("second pass replaced snapshot during outage: total = %d, measured at = %v, want %d at %v",
			after.TotalBytes, after.MeasuredAt, before.TotalBytes, before.MeasuredAt)
	}

	measurer.interval = time.Hour
	measurer.sizer = NewSizer(nil, affected.store)
	if err := measurer.run(t.Context(), affected.db); err != nil {
		t.Fatal(err)
	}
	assertStorageBytes(t, "retried configuration", readSizedRow[models.ConfigurationVersion](t, affected.db, cv.ID).SizeBytes, configurationBytes)
	sizedRun := readSizedRow[models.Run](t, affected.db, run.ID)
	assertStorageBytes(t, "retried logs", sizedRun.LogBytes, logBytes)
	assertStorageBytes(t, "retried artifacts", sizedRun.ArtifactBytes, artifactBytes)
	recovered := readSnapshot(affected)
	wantTotal := 50 + configurationBytes + logBytes + artifactBytes
	if recovered.TotalBytes != wantTotal || recovered.UnsizedCount != 0 ||
		recovered.MeasuredAt == nil || !recovered.MeasuredAt.After(*before.MeasuredAt) {
		t.Errorf("recovery snapshot: total = %d, unsized = %d, measured at = %v, want %d complete and newer than %v",
			recovered.TotalBytes, recovered.UnsizedCount, recovered.MeasuredAt, wantTotal, before.MeasuredAt)
	}
	if snapshot := readSnapshot(unmeasured); snapshot.MeasuredAt == nil || snapshot.UnsizedCount != 0 {
		t.Errorf("never-measured organization did not get a complete snapshot after recovery: %+v", snapshot)
	}
}

func TestMeasurer_OutageCrossesSizingCutoff(t *testing.T) {
	first := newSizingFixture(t)
	sqlOnly := newSizingFixture(t)
	crossing := newSizingFixture(t)
	scopeStoragePass(t, first.db, first, sqlOnly, crossing)
	now := time.Now().UTC()
	initial, err := repository.MeasureOrganizationStorage(t.Context(), crossing.db, crossing.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	crossing.create(&models.StateVersion{WorkspaceID: crossing.ws.ID, Size: 70})
	firstCV := first.config(models.ConfigurationVersionStatusUploaded, "2 days")
	crossingCV := crossing.config(models.ConfigurationVersionStatusUploaded, "1 day")
	if err := crossing.db.Model(crossingCV).UpdateColumn("updated_at", now.Add(-sizeFinalAge+time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	// Make the row eligible after sizing, just before the crossing organization starts its transaction.
	if err := first.db.Callback().Create().After("gorm:create").Register("storageusage:advance_clock", func(tx *gorm.DB) {
		if snapshot, ok := tx.Statement.Dest.(*models.OrganizationStorageSnapshot); ok && snapshot.OrganizationID == sqlOnly.org.ID {
			now = now.Add(time.Hour)
			if err := crossing.db.Model(crossingCV).UpdateColumn("updated_at", gorm.Expr("clock_timestamp() - interval '24 hours'")).Error; err != nil {
				_ = tx.AddError(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	var listed []string
	broken := &listingOverride{Client: first.store, list: func(_ context.Context, prefix string) ([]storage.ObjectInfo, error) {
		listed = append(listed, prefix)
		now = now.Add(time.Second)
		return nil, errors.New("storage is unreachable")
	}}
	broken.probe = func() error { return errors.New("storage is unreachable") }
	measurer := NewMeasurer(nil, broken, time.Hour)
	measurer.sizer.now = func() time.Time { return now }
	if err := measurer.run(t.Context(), first.db); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != models.ConfigurationVersionStoragePrefix(firstCV.ID) {
		t.Fatalf("listings = %v, want only the resource eligible at sizing start", listed)
	}
	var published models.OrganizationStorageSnapshot
	if err := sqlOnly.db.Take(&published, "organization_id = ?", sqlOnly.org.ID).Error; err != nil || published.MeasuredAt == nil {
		t.Fatalf("SQL-only organization did not publish: %+v, %v", published, err)
	}
	var snapshot models.OrganizationStorageSnapshot
	if err := crossing.db.Take(&snapshot, "organization_id = ?", crossing.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if snapshot.TotalBytes != initial.TotalBytes || snapshot.MeasuredAt == nil || !snapshot.MeasuredAt.Equal(*initial.MeasuredAt) {
		t.Errorf("outage changed snapshot at sizing cutoff: total = %d, measured at = %v, want %d at %v",
			snapshot.TotalBytes, snapshot.MeasuredAt, initial.TotalBytes, initial.MeasuredAt)
	}
}

func TestMeasurer_LockWaitUsesTransactionTime(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	cv := f.config(models.ConfigurationVersionStatusUploaded, "1 hour")
	f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Size: 70})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	key := "storage-measure:" + f.org.ID.String()
	blocker := f.db.WithContext(ctx).Begin()
	defer blocker.Rollback()
	if err := blocker.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", key).Error; err != nil {
		t.Fatal(err)
	}
	var cutoff time.Time
	if err := f.db.Raw("SELECT clock_timestamp() + interval '2 seconds'").Row().Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(cv).UpdateColumn("updated_at", cutoff.Add(-sizeFinalAge)).Error; err != nil {
		t.Fatal(err)
	}

	pass := NewMeasurer(nil, f.store, time.Hour)
	done := make(chan struct{})
	var passErr error
	go func() {
		defer close(done)
		passErr = pass.measureOrganizations(ctx, f.db.WithContext(ctx), nil, true)
	}()
	defer func() {
		cancel()
		<-done
	}()
	var started time.Time
	for started.IsZero() {
		if ctx.Err() != nil {
			t.Fatal("measurement did not wait for the advisory lock")
		}
		err := f.db.WithContext(ctx).Raw(`SELECT a.xact_start FROM pg_stat_activity a
			JOIN pg_locks l ON l.pid = a.pid
			WHERE a.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted
			  AND ((l.classid::bigint << 32) | l.objid::bigint) = hashtextextended(?, 0)`, key).Row().Scan(&started)
		if errors.Is(err, sql.ErrNoRows) {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !started.Before(cutoff) {
		t.Fatalf("measurement transaction began at %s, after cutoff %s", started, cutoff)
	}
	if err := f.db.WithContext(ctx).Exec("SELECT pg_sleep(GREATEST(0, EXTRACT(epoch FROM (CAST(? AS timestamptz) - clock_timestamp())) + 0.05))", cutoff).Error; err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit().Error; err != nil {
		t.Fatal(err)
	}
	<-done
	if passErr != nil {
		t.Fatal(passErr)
	}
	var got models.OrganizationStorageSnapshot
	if err := f.db.Take(&got, "organization_id = ?", f.org.ID).Error; err != nil {
		t.Fatalf("eligible snapshot was skipped after waiting for the lock: %v", err)
	}
	if got.MeasuredAt == nil || !got.MeasuredAt.Equal(started) || got.TotalBytes != 70 || got.UnsizedCount != 1 {
		t.Fatalf("snapshot = %+v, want the transaction at %s with 70 bytes and one unsized row", got, started)
	}
}

func TestMeasurer_OutageOutlastsSizingBudget(t *testing.T) {
	first := newSizingFixture(t)
	later := newSizingFixture(t)
	sqlOnly := newSizingFixture(t)
	scopeStoragePass(t, first.db, first, later, sqlOnly)
	cv := first.config(models.ConfigurationVersionStatusUploaded, "2 days")
	later.config(models.ConfigurationVersionStatusUploaded, "3 days")
	sqlOnly.create(&models.StateVersion{WorkspaceID: sqlOnly.ws.ID, Size: 70})
	var listed []string
	broken := &listingOverride{Client: first.store, list: func(_ context.Context, prefix string) ([]storage.ObjectInfo, error) {
		listed = append(listed, prefix)
		return nil, errors.New("storage is unreachable")
	}}
	broken.probe = func() error { return errors.New("storage is unreachable") }
	measurer := NewMeasurer(nil, broken, 4*time.Second)
	reporter := &recordingReporter{}
	measurer.SetReporter(reporter)
	now := time.Now()
	measurer.sizer.now = func() time.Time { return now }
	measurer.sizer.wait = func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	if err := measurer.run(t.Context(), first.db); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != models.ConfigurationVersionStoragePrefix(cv.ID) {
		t.Fatalf("listings = %v, want only the first resource", listed)
	}
	if len(reporter.kinds) != 1 || reporter.kinds[0] != "snapshot" {
		t.Errorf("measurement failures = %v, want one snapshot failure for the already counted listing", reporter.kinds)
	}
	var snapshots []models.OrganizationStorageSnapshot
	if err := sqlOnly.db.Where("organization_id IN ?", []uuid.UUID{first.org.ID, later.org.ID, sqlOnly.org.ID}).
		Find(&snapshots).Error; err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 1 || snapshots[0].OrganizationID != sqlOnly.org.ID || snapshots[0].TotalBytes != 70 {
		t.Fatalf("published %d snapshots during the outage, want only the SQL-only organization's 70 bytes", len(snapshots))
	}
}

func TestMeasurer_PublishesBacklogAfterPrefixListingFailure(t *testing.T) {
	affected := newSizingFixture(t)
	waiting := newSizingFixture(t)
	scopeStoragePass(t, affected.db, affected, waiting)
	failed := affected.config(models.ConfigurationVersionStatusUploaded, "2 days")
	pending := waiting.config(models.ConfigurationVersionStatusUploaded, "3 days")
	affected.create(&models.StateVersion{WorkspaceID: affected.ws.ID, Size: 40})
	waiting.create(&models.StateVersion{WorkspaceID: waiting.ws.ID, Size: 70})
	failedPrefix := models.ConfigurationVersionStoragePrefix(failed.ID)
	affected.put(models.ConfigurationVersionStoragePrefix(pending.ID)+"archive", "waiting to be sized")

	var listed []string
	store := &listingOverride{Client: affected.store, list: func(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
		listed = append(listed, prefix)
		if prefix == failedPrefix {
			return nil, errors.New("prefix listing is unavailable")
		}
		return affected.store.List(ctx, prefix)
	}}
	measurer := NewMeasurer(nil, store, 4*time.Second)
	now := time.Now()
	measurer.sizer.now = func() time.Time { return now }
	measurer.sizer.wait = func(ctx context.Context, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	if err := measurer.run(t.Context(), affected.db); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0] != failedPrefix {
		t.Fatalf("listings = %v, want only the failed prefix %s", listed, failedPrefix)
	}
	for _, org := range []struct {
		fixture *sizingFixture
		bytes   int64
	}{
		{affected, 40},
		{waiting, 70},
	} {
		var snapshot models.OrganizationStorageSnapshot
		err := org.fixture.db.Take(&snapshot, "organization_id = ?", org.fixture.org.ID).Error
		if err != nil || snapshot.MeasuredAt == nil || snapshot.TotalBytes != org.bytes || snapshot.UnsizedCount != 1 {
			t.Errorf("healthy bucket snapshot for %s: total = %d, unsized = %d, error = %v, want a measurement with %d bytes and one unsized row",
				org.fixture.org.ID, snapshot.TotalBytes, snapshot.UnsizedCount, err, org.bytes)
		}
	}
}

func TestMeasurer_ListRunsOutOfSizingTime(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	f.config(models.ConfigurationVersionStatusUploaded, "2 days")
	f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Size: 70})
	store := &listingOverride{Client: f.store, list: func(ctx context.Context, _ string) ([]storage.ObjectInfo, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	reporter := &recordingReporter{}
	measurer := NewMeasurer(nil, store, time.Second)
	measurer.SetReporter(reporter)
	if err := measurer.run(t.Context(), f.db); err != nil {
		t.Fatal(err)
	}
	if len(reporter.kinds) != 0 {
		t.Errorf("sizing deadline counted as a failure: %v", reporter.kinds)
	}
	var got models.OrganizationStorageSnapshot
	err := f.db.Take(&got, "organization_id = ?", f.org.ID).Error
	if err != nil || got.MeasuredAt == nil || got.TotalBytes != 70 || got.UnsizedCount != 1 {
		t.Fatalf("healthy backlog snapshot = %+v, error = %v, want 70 bytes and one unsized row", got, err)
	}
}

func TestMeasurer_ReportsBucketFailureAfterListingTimeout(t *testing.T) {
	f := newSizingFixture(t)
	scopeStoragePass(t, f.db, f)
	before, err := repository.MeasureOrganizationStorage(t.Context(), f.db, f.org.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.config(models.ConfigurationVersionStatusUploaded, "2 days")
	listingTimedOut := false
	store := &listingOverride{
		Client: f.store,
		list: func(ctx context.Context, _ string) ([]storage.ObjectInfo, error) {
			<-ctx.Done()
			listingTimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			return nil, ctx.Err()
		},
		probe: func() error { return errors.New("bucket listing is unavailable") },
	}
	var logs bytes.Buffer
	logger.InitWithOptions(logger.Options{Level: "warn", Output: &logs})
	t.Cleanup(func() { logger.Init("") })
	reporter := &recordingReporter{}
	measurer := NewMeasurer(nil, store, 2*time.Second)
	measurer.SetReporter(reporter)
	if err := measurer.run(t.Context(), f.db); err != nil {
		t.Fatal(err)
	}
	if !listingTimedOut {
		t.Fatal("object listing did not reach the sizing deadline")
	}
	if len(reporter.kinds) != 1 || reporter.kinds[0] != "snapshot" {
		t.Errorf("measurement failures = %v, want one snapshot failure for the bucket check", reporter.kinds)
	}
	if !strings.Contains(logs.String(), "bucket listing is unavailable") {
		t.Errorf("bucket error missing from logs: %q", logs.String())
	}
	var after models.OrganizationStorageSnapshot
	if err := f.db.Take(&after, "organization_id = ?", f.org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.MeasuredAt == nil || !after.MeasuredAt.Equal(*before.MeasuredAt) {
		t.Errorf("snapshot measured at %v, want previous timestamp %v", after.MeasuredAt, before.MeasuredAt)
	}
}

func TestMeasurer_PublishesAfterSizingQueryStops(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		wantFailures    int
	}{
		{"SQL error", "SELECT 1 / 0", 1},
		{"sizing budget expires during statement", "SELECT pg_sleep(0.75)", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSizingFixture(t)
			scopeStoragePass(t, f.db, f)
			cv := f.config(models.ConfigurationVersionStatusUploaded, "2 days")
			f.create(&models.StateVersion{WorkspaceID: f.ws.ID, Size: 70})
			var queryRan bool
			if err := f.db.Callback().Query().Before("gorm:query").Register("storageusage:test_candidate_statement", func(tx *gorm.DB) {
				if tx.Statement.TableExpr != nil && strings.Contains(tx.Statement.TableExpr.SQL, "AS resources") {
					queryRan = true
					if _, err := tx.Statement.ConnPool.ExecContext(tx.Statement.Context, tc.statement); err != nil {
						_ = tx.AddError(err)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			reporter := &recordingReporter{}
			measurer := NewMeasurer(nil, f.store, time.Second)
			measurer.SetReporter(reporter)
			err := measurer.run(t.Context(), f.db)
			if !queryRan || err != nil {
				t.Errorf("candidate query ran = %t, pass error = %v, want continued measurement", queryRan, err)
			}
			if len(reporter.kinds) != tc.wantFailures {
				t.Errorf("measurement failures = %v, want %d", reporter.kinds, tc.wantFailures)
			}
			var got models.OrganizationStorageSnapshot
			err = f.db.Take(&got, "organization_id = ?", f.org.ID).Error
			if err != nil || got.MeasuredAt == nil || got.TotalBytes != 70 || got.UnsizedCount != 1 {
				t.Fatalf("snapshot = %+v, error = %v, want 70 bytes and one unsized row", got, err)
			}
			if readSizedRow[models.ConfigurationVersion](t, f.db, cv.ID).SizeBytes != nil {
				t.Fatal("configured sizing phase did not stop before listing")
			}
		})
	}
}

// Keep the real queries, ordering and locks while limiting the background pass to test-owned rows.
func scopeStoragePass(t *testing.T, db *gorm.DB, fixtures ...*sizingFixture) {
	t.Helper()
	var orgs []uuid.UUID
	var workspaces []string
	for _, fixture := range fixtures {
		orgs = append(orgs, fixture.org.ID)
		workspaces = append(workspaces, fixture.ws.ID)
	}
	if err := db.Callback().Query().Before("gorm:query").Register("storageusage:test_pass_scope", func(tx *gorm.DB) {
		stmt := tx.Statement
		if stmt.TableExpr == nil {
			return
		}
		switch {
		case stmt.TableExpr.SQL == "organizations o":
			stmt.AddClause(clause.Where{Exprs: []clause.Expression{clause.Expr{SQL: "o.id IN ?", Vars: []any{orgs}}}})
		case strings.Contains(stmt.TableExpr.SQL, "AS resources"):
			stmt.AddClause(clause.Where{Exprs: []clause.Expression{clause.Expr{
				SQL:  "resources.workspace_id IN ?",
				Vars: []any{workspaces},
			}}})
		}
	}); err != nil {
		t.Fatal(err)
	}
}

type listingOverride struct {
	storage.Client
	list  func(context.Context, string) ([]storage.ObjectInfo, error)
	probe func() error
}

func (s *listingOverride) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	return s.list(ctx, prefix)
}

func (s *listingOverride) ListPages(ctx context.Context, prefix string, visit func([]storage.ObjectInfo) error) error {
	if s.probe != nil {
		return s.probe()
	}
	return s.Client.ListPages(ctx, prefix, visit)
}

func assertIndependentWrites(t *testing.T, f *sizingFixture, pid int) {
	t.Helper()
	run := f.run(models.RunStatusApplying, "1 hour")
	cv := f.config(models.ConfigurationVersionStatusPending, "1 hour")
	removed := &models.Workspace{ProjectID: f.proj.ID, Name: "removed-" + uuid.NewString()}
	f.create(removed)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	db := f.db.WithContext(ctx)
	state := &models.StateVersion{WorkspaceID: f.ws.ID, Size: 100}
	if _, err := repository.NewStateVersionRepository(db).CreateNextVersion(state); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Unscoped().Delete(state).Error; err != nil {
			t.Error(err)
		}
	})
	run.Status = models.RunStatusApplied
	completed := time.Now()
	run.CompletedAt = &completed
	if updated, err := repository.NewRunRepository(db).CompleteIfNotCanceled(run); err != nil || !updated {
		t.Fatalf("completing run: updated=%v, error=%v", updated, err)
	}
	if err := repository.NewConfigurationVersionRepository(db).UpdateStatus(cv.ID, models.ConfigurationVersionStatusUploaded); err != nil {
		t.Fatal(err)
	}
	if deleted, err := repository.NewWorkspaceRepository(db).Remove(removed.ID); err != nil || !deleted {
		t.Fatalf("deleting workspace: deleted=%v, error=%v", deleted, err)
	}
	var waiting int
	if err := db.Raw(`SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND ? = ANY(pg_blocking_pids(pid))`, pid).
		Scan(&waiting).Error; err != nil {
		t.Fatal(err)
	}
	if waiting != 0 {
		t.Errorf("%d waiters on measurer session %d", waiting, pid)
	}
}

func assertStoragePassExcluded(t *testing.T, f *sizingFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	store := &listingOverride{Client: f.store, list: func(context.Context, string) ([]storage.ObjectInfo, error) {
		t.Error("second replica reached a listing")
		return nil, nil
	}}
	reporter := &recordingReporter{}
	measurer := NewMeasurer(nil, store, time.Hour)
	measurer.SetReporter(reporter)
	if err := measurer.run(ctx, f.db); err != nil {
		t.Fatalf("running second replica while lock is held: %v", err)
	}
	if len(reporter.ages) != 0 {
		t.Error("second replica started a measurement pass")
	}
}
