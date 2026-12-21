// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package runner

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A monitor that just started cannot treat the platform outage as launcher silence.
func TestMonitorRecovery_StartupGracePreservesAnExistingLauncher(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	runner := func(name string, silentFor time.Duration) *models.Runner {
		beat := time.Now().Add(-silentFor)
		r := &models.Runner{ID: uuid.New(), Name: name + "-" + sfx, Kind: models.RunnerKindHosted, HostedGroup: "monitor-" + sfx, Status: models.RunnerStatusBusy, LastHeartbeatAt: &beat}
		if err := db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Delete(&models.Runner{}, "id = ?", r.ID) })
		return r
	}
	// Held for the full wait, then a few seconds of claims on a loaded host.
	claiming := runner("claiming", OfflineAfter/2+15*time.Second)
	gone := runner("gone", OfflineAfter+30*time.Second)

	NewMonitorService(repository.NewRunnerRepository(db)).markStaleRunners(t.Context())

	var c, g models.Runner
	db.First(&c, "id = ?", claiming.ID)
	db.First(&g, "id = ?", gone.ID)
	if c.Status == models.RunnerStatusOffline {
		t.Errorf("a launcher silent for %s, inside its heartbeat gap, was marked offline", OfflineAfter/2+15*time.Second)
	}
	if g.Status != models.RunnerStatusBusy {
		t.Errorf("fresh monitor settled an existing launcher before recovery grace: %s", g.Status)
	}
}

type monitorRecoveryFixture struct {
	db      *gorm.DB
	runner  *models.Runner
	monitor *MonitorService
	now     time.Time
}

func newMonitorRecoveryFixture(t *testing.T) *monitorRecoveryFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return seedMonitorRecoveryFixture(t, db)
}

func seedMonitorRecoveryFixture(t *testing.T, db *gorm.DB) *monitorRecoveryFixture {
	t.Helper()
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := &monitorRecoveryFixture{db: db, now: time.Now()}
	stale := f.now.Add(-10 * time.Minute)
	f.runner = &models.Runner{ID: uuid.New(), Name: "monitor-recovery-" + uuid.NewString(), Kind: models.RunnerKindHosted, HostedGroup: "monitor-recovery-" + uuid.NewString(), Status: models.RunnerStatusBusy, LastHeartbeatAt: &stale}
	if err := db.Create(f.runner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(&models.Runner{}, "id = ?", f.runner.ID).Error; err != nil {
			t.Error(err)
		}
	})
	f.monitor = NewMonitorService(repository.NewRunnerRepository(db))
	f.monitor.now = func() time.Time { return f.now }
	f.monitor.healthySince, f.monitor.lastHealthy = f.now, f.now
	return f
}

func (f *monitorRecoveryFixture) tick(t *testing.T, elapsed time.Duration) {
	t.Helper()
	f.now = f.now.Add(elapsed)
	f.monitor.markStaleRunners(t.Context())
}

func (f *monitorRecoveryFixture) assertStatus(t *testing.T, want models.RunnerStatus) {
	t.Helper()
	var runner models.Runner
	if err := f.db.First(&runner, "id = ?", f.runner.ID).Error; err != nil {
		t.Fatal(err)
	}
	if runner.Status != want {
		t.Fatalf("runner status = %s, want %s", runner.Status, want)
	}
}

func (f *monitorRecoveryFixture) finishRecovery(t *testing.T) {
	t.Helper()
	// A healthy observation starts grace, and observations continue while it elapses.
	recovered := f.monitor.healthySince
	if f.monitor.uncertain {
		recovered = f.now.Add(30 * time.Second)
	}
	f.tick(t, 30*time.Second)
	if !f.monitor.healthySince.Equal(recovered) {
		t.Fatalf("recovery grace started at %s, want %s", f.monitor.healthySince, recovered)
	}
	for f.now.Before(recovered.Add(RecoveryGrace)) {
		f.assertStatus(t, models.RunnerStatusBusy)
		f.tick(t, 30*time.Second)
	}
	f.assertStatus(t, models.RunnerStatusOffline)
}

func TestMonitorRecovery_HealthyTicksEventuallySettleASilentLauncher(t *testing.T) {
	f := newMonitorRecoveryFixture(t)
	for range 4 {
		f.tick(t, 30*time.Second)
		f.assertStatus(t, models.RunnerStatusBusy)
	}
	f.tick(t, 30*time.Second)
	f.assertStatus(t, models.RunnerStatusOffline)
}

func TestMonitorRecovery_UncertainObservationsRestartGrace(t *testing.T) {
	for _, scenario := range []string{"database error", "successful late observation", "missed interval", "canceled observation", "successful late mutation"} {
		t.Run(scenario, func(t *testing.T) {
			f := newMonitorRecoveryFixture(t)
			f.monitor.healthySince = f.now.Add(-RecoveryGrace)
			fault := true
			if err := f.db.Callback().Raw().Before("gorm:raw").Register("monitor:health_fault", func(tx *gorm.DB) {
				if !fault || strings.TrimSpace(tx.Statement.SQL.String()) != "SELECT 1" {
					return
				}
				deadline, bounded := tx.Statement.Context.Deadline()
				if !bounded || time.Until(deadline) > monitorBudget {
					t.Error("database observation has no five-second context bound")
				}
				switch scenario {
				case "database error":
					_ = tx.AddError(errors.New("database unavailable"))
				case "successful late observation":
					f.now = f.now.Add(monitorBudget + time.Second)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := f.db.Callback().Update().Before("gorm:update").Register("monitor:mutation_fault", func(tx *gorm.DB) {
				if !fault || scenario != "successful late mutation" || tx.Statement.Table != "runners" {
					return
				}
				deadline, bounded := tx.Statement.Context.Deadline()
				if !bounded || time.Until(deadline) > monitorBudget {
					t.Error("database mutation has no five-second context bound")
				}
				var timeout string
				if err := tx.Session(&gorm.Session{NewDB: true}).Raw("SELECT current_setting('statement_timeout')").Scan(&timeout).Error; err != nil {
					t.Error(err)
				}
				if timeout != "5s" {
					t.Errorf("mutation statement timeout = %q, want 5s", timeout)
				}
				f.now = f.now.Add(monitorBudget + time.Second)
			}); err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "missed interval":
				f.tick(t, f.monitor.interval+monitorBudget+time.Second)
			case "canceled observation":
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				f.monitor.markStaleRunners(ctx)
			default:
				f.tick(t, 30*time.Second)
			}
			f.assertStatus(t, models.RunnerStatusBusy)
			fault = false
			f.finishRecovery(t)
		})
	}
}

func TestMonitorRecovery_RepeatedOutagesRestartTheFullGrace(t *testing.T) {
	f := newMonitorRecoveryFixture(t)
	f.monitor.healthySince = f.now.Add(-RecoveryGrace)
	unavailable := true
	if err := f.db.Callback().Raw().Before("gorm:raw").Register("monitor:repeated_outage", func(tx *gorm.DB) {
		if unavailable && strings.TrimSpace(tx.Statement.SQL.String()) == "SELECT 1" {
			_ = tx.AddError(errors.New("database unavailable"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	f.tick(t, 30*time.Second)
	unavailable = false
	for range 4 {
		f.tick(t, 30*time.Second)
		f.assertStatus(t, models.RunnerStatusBusy)
	}
	unavailable = true
	f.tick(t, 30*time.Second)
	unavailable = false
	f.finishRecovery(t)
}

func TestMonitorRecovery_ReplicaStartupKeepsItsOwnGrace(t *testing.T) {
	f := newMonitorRecoveryFixture(t)
	f.monitor.healthySince = f.now.Add(-RecoveryGrace)
	replica := NewMonitorService(repository.NewRunnerRepository(f.db))
	replica.now = func() time.Time { return f.now }
	replica.healthySince, replica.lastHealthy = f.now, f.now
	f.now = f.now.Add(30 * time.Second)
	replica.markStaleRunners(t.Context())
	f.assertStatus(t, models.RunnerStatusBusy)
	// A replica with a continuous healthy history still settles an actually silent launcher.
	f.monitor.markStaleRunners(t.Context())
	f.assertStatus(t, models.RunnerStatusOffline)
}

func TestMonitorRecovery_ReplicasRecoverAtTheirOwnFirstHealthyObservation(t *testing.T) {
	// Both replicas share the fixture, and settlement can sweep every eligible runner in it.
	db := dbtest.Throwaway(t, "sw_monitor_replica_recovery_", &gorm.Config{})
	f := seedMonitorRecoveryFixture(t, db)
	f.monitor.healthySince = f.now.Add(-RecoveryGrace)
	replica := NewMonitorService(repository.NewRunnerRepository(f.db))
	replica.now = func() time.Time { return f.now }
	replica.healthySince, replica.lastHealthy = f.monitor.healthySince, f.now
	unavailable := true
	if err := f.db.Callback().Raw().Before("gorm:raw").Register("monitor:replica_outage", func(tx *gorm.DB) {
		if unavailable && strings.TrimSpace(tx.Statement.SQL.String()) == "SELECT 1" {
			_ = tx.AddError(errors.New("database unavailable to both replicas"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	f.tick(t, 30*time.Second)
	replica.markStaleRunners(t.Context())
	f.assertStatus(t, models.RunnerStatusBusy)
	unavailable = false
	f.tick(t, 30*time.Second)
	firstRecovery := f.now
	// The second replica observes recovery one tick later.
	for range 4 {
		f.tick(t, 30*time.Second)
		replica.markStaleRunners(t.Context())
		f.assertStatus(t, models.RunnerStatusBusy)
	}
	if !f.monitor.healthySince.Equal(firstRecovery) || !replica.healthySince.Equal(firstRecovery.Add(30*time.Second)) {
		t.Fatal("replicas did not retain their independent recovery observations")
	}
	f.now = f.now.Add(30 * time.Second)
	replica.markStaleRunners(t.Context())
	f.assertStatus(t, models.RunnerStatusBusy)
	f.monitor.markStaleRunners(t.Context())
	f.assertStatus(t, models.RunnerStatusOffline)
}

func TestMonitorRecovery_OrdinaryTickJitterDoesNotRestartGrace(t *testing.T) {
	f := newMonitorRecoveryFixture(t)
	started := f.monitor.healthySince
	for range 4 {
		f.tick(t, 31*time.Second)
		f.assertStatus(t, models.RunnerStatusBusy)
	}
	f.tick(t, 31*time.Second)
	f.assertStatus(t, models.RunnerStatusOffline)
	if !f.monitor.healthySince.Equal(started) {
		t.Fatal("ordinary one-second tick jitter restarted recovery grace")
	}
}

// monitorBeginPool observes transaction creation before GORM issues any SQL in it.
type monitorBeginPool struct {
	*sql.DB
	begin func(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

func (p monitorBeginPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
	return p.begin(ctx, opts)
}

func TestMonitorRecovery_BlockedHealthObservationIsBounded(t *testing.T) {
	// Settlement sweeps all eligible runners and reservations in its database.
	// Keep other packages' rows outside the statement this proof times.
	db := dbtest.Throwaway(t, "sw_monitor_budget_", &gorm.Config{})
	f := seedMonitorRecoveryFixture(t, db)
	f.monitor.healthySince = f.now.Add(-RecoveryGrace)
	pool, err := f.db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	connection, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	var deadline, entered time.Time
	var probeErr, beginErr, beginContextErr, settlementErr error
	var settlementCtx context.Context
	var settlementStarted bool
	if err := f.db.Callback().Raw().Before("gorm:raw").Register("monitor:test_probe_deadline", func(tx *gorm.DB) {
		if tx.Statement.SQL.String() == "SELECT 1" {
			entered = time.Now()
			deadline, _ = tx.Statement.Context.Deadline()
		}
		if tx.Statement.SQL.String() == "SET LOCAL statement_timeout = '5s'" {
			settlementStarted = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Callback().Raw().After("gorm:raw").Register("monitor:test_probe_result", func(tx *gorm.DB) {
		if tx.Statement.SQL.String() == "SELECT 1" {
			probeErr = tx.Error
		}
		if settlementCtx != nil && tx.Statement.Context == settlementCtx && tx.Error != nil {
			settlementErr = tx.Error
		}
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	started := time.Now()
	f.monitor.markStaleRunners(ctx)
	if entered.IsZero() || deadline.Before(started.Add(monitorBudget)) || deadline.After(entered.Add(monitorBudget)) {
		t.Errorf("health probe deadline = %v, want probe start plus %v", deadline, monitorBudget)
	}
	if !errors.Is(probeErr, context.DeadlineExceeded) {
		t.Errorf("blocked health probe returned %v, want DeadlineExceeded", probeErr)
	}
	if !f.monitor.uncertain {
		t.Error("blocked health probe did not mark the monitor uncertain")
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	f.assertStatus(t, models.RunnerStatusBusy)

	f.tick(t, 30*time.Second)
	if f.monitor.uncertain || !f.monitor.healthySince.Equal(f.now) {
		t.Fatalf("the first healthy observation did not restart recovery grace: recovery grace started at %v, want %v", f.monitor.healthySince, f.now)
	}
	f.assertStatus(t, models.RunnerStatusBusy)

	// Spend the first budget after the real update. On the next attempt,
	// hold the sole connection while database/sql tries to begin the transaction.
	lateUpdate, forcedBegin, beginTimeoutProved := false, false, false
	originalPool := f.db.Statement.ConnPool
	defer func() { f.db.Statement.ConnPool = originalPool }()
	f.db.Statement.ConnPool = monitorBeginPool{
		DB: pool,
		begin: func(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
			settlementCtx = ctx
			deadline, bounded := ctx.Deadline()
			if !bounded || time.Until(deadline) > monitorBudget {
				t.Fatal("settlement has no five-second context bound")
			}
			force := lateUpdate && !forcedBegin
			if force {
				forcedBegin = true
				held, err := pool.Conn(ctx)
				if err != nil {
					t.Fatalf("reserve the sole connection before BeginTx: %v", err)
				}
				defer func() {
					if err := held.Close(); err != nil {
						t.Errorf("release the BeginTx blocker: %v", err)
					}
				}()
			}
			tx, err := pool.BeginTx(ctx, opts)
			beginErr, beginContextErr = err, ctx.Err()
			if force {
				beginTimeoutProved = tx == nil &&
					errors.Is(beginErr, context.DeadlineExceeded) &&
					errors.Is(beginContextErr, context.DeadlineExceeded)
				if !beginTimeoutProved {
					t.Errorf("blocked BeginTx returned transaction present=%t, error=%v, context error=%v, want DeadlineExceeded",
						tx != nil, beginErr, beginContextErr)
				}
			}
			return tx, err
		},
	}
	if err := f.db.Callback().Update().After("gorm:update").Register("monitor:test_late_settlement", func(tx *gorm.DB) {
		if tx.Statement.Table != "runners" {
			return
		}
		if tx.Error != nil {
			settlementErr = tx.Error
		} else if !lateUpdate && tx.RowsAffected > 0 {
			f.now = f.now.Add(monitorBudget)
			lateUpdate = true
		}
	}); err != nil {
		t.Fatal(err)
	}

	// Allow the late update, the blocked BeginTx, one additional observed
	// expiry, and one opportunity to settle.
	const maxCycles = 4
	for cycle := 1; cycle <= maxCycles; cycle++ {
		graceStart := f.monitor.healthySince
		graceEnds := graceStart.Add(RecoveryGrace)
		for f.now.Add(30 * time.Second).Before(graceEnds) {
			f.tick(t, 30*time.Second)
			if f.monitor.uncertain || !f.monitor.lastHealthy.Equal(f.now) || !f.monitor.healthySince.Equal(graceStart) || settlementCtx != nil {
				t.Fatalf("cycle %d: recovery grace changed or settlement started early", cycle)
			}
			f.assertStatus(t, models.RunnerStatusBusy)
		}

		wasLate := lateUpdate
		f.tick(t, graceEnds.Sub(f.now))
		if settlementCtx == nil {
			t.Fatalf("cycle %d: settlement was not observed after grace (health probe: %v)", cycle, probeErr)
		}
		beginTimedOut := errors.Is(beginErr, context.DeadlineExceeded) &&
			errors.Is(beginContextErr, context.DeadlineExceeded)
		if beginErr != nil && !beginTimedOut {
			t.Fatalf("cycle %d: transaction creation failed without a deadline: %v", cycle, beginErr)
		}
		if settlementStarted != (beginErr == nil) {
			t.Fatalf("cycle %d: settlement SQL started=%t after BeginTx returned %v", cycle, settlementStarted, beginErr)
		}
		var pgErr *pgconn.PgError
		statementTimedOut := errors.Is(settlementErr, context.DeadlineExceeded) ||
			(errors.As(settlementErr, &pgErr) && pgErr.Code == "57014" && strings.Contains(pgErr.Message, "statement timeout"))
		if settlementErr != nil && !statementTimedOut {
			t.Fatalf("cycle %d: settlement failed without a deadline: %v", cycle, settlementErr)
		}
		timedOut := (!wasLate && lateUpdate) || beginTimedOut || statementTimedOut ||
			(f.monitor.uncertain && errors.Is(settlementCtx.Err(), context.DeadlineExceeded))
		if !timedOut {
			if f.monitor.uncertain || !lateUpdate || !beginTimeoutProved {
				t.Fatalf("cycle %d: settled before proving both timeouts or without a healthy result", cycle)
			}
			f.assertStatus(t, models.RunnerStatusOffline)
			return
		}
		if !f.monitor.uncertain {
			t.Fatalf("cycle %d: late settlement did not return the monitor to uncertainty", cycle)
		}
		f.assertStatus(t, models.RunnerStatusBusy)
		if cycle == maxCycles {
			break
		}

		settlementCtx, beginErr, beginContextErr, settlementErr = nil, nil, nil, nil
		settlementStarted = false
		f.tick(t, 30*time.Second)
		if f.monitor.uncertain || !f.monitor.healthySince.Equal(f.now) || settlementCtx != nil {
			t.Fatalf("cycle %d: recovery grace started at %v, want %v after settlement timeout", cycle, f.monitor.healthySince, f.now)
		}
		f.assertStatus(t, models.RunnerStatusBusy)
	}
	t.Fatalf("settlement did not succeed within %d recovery cycles", maxCycles)
}

func TestMonitorRecovery_BlockedMutationCannotResumeAfterRecovery(t *testing.T) {
	f := newMonitorRecoveryFixture(t)
	f.monitor.healthySince = f.now.Add(-RecoveryGrace)
	tx := f.db.WithContext(t.Context()).Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer func() { _ = tx.Rollback().Error }()
	if err := tx.Exec("SELECT id FROM runners WHERE id = ? FOR UPDATE", f.runner.ID).Error; err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	f.monitor.markStaleRunners(t.Context())
	if elapsed := time.Since(started); elapsed < monitorBudget-time.Second || elapsed > monitorBudget+2*time.Second {
		t.Errorf("blocked mutation elapsed %s, want five-second bound", elapsed)
	}
	if err := tx.Rollback().Error; err != nil {
		t.Fatal(err)
	}
	f.assertStatus(t, models.RunnerStatusBusy)
	f.finishRecovery(t)
}
