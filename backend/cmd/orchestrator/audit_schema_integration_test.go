// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func setUpDatabase(t *testing.T, f *audittest.Fixture, legacy, integrity bool) (string, *gorm.DB) {
	t.Helper()
	name := f.Database(true)
	db, err := f.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	if legacy {
		if err := audittest.SeedLegacy(f, name, "public", audittest.LegacyShape{}); err != nil {
			t.Fatal(err)
		}
	}
	if integrity {
		if err := models.MigrateAuditIntegrity(context.Background(), db); err != nil {
			t.Fatal(err)
		}
	}
	return name, db
}

var auditSchemaWaitTiming = schemaWaitTiming{
	interval: 100 * time.Millisecond, checkTimeout: 10 * time.Second, failureWindow: 2 * time.Minute,
}

// startWait runs the orchestrator's production wait in the background and reports when it returns.
func startWait(t *testing.T, ctx context.Context, db *gorm.DB) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- waitForSchema(ctx, func(checkCtx context.Context) ([]string, error) {
			return models.MissingSchema(db.WithContext(checkCtx))
		}, auditSchemaWaitTiming, t.Logf)
	}()
	return done
}

func stillWaiting(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the orchestrator stopped waiting: %v", err)
	case <-time.After(time.Second):
	}
}

// TestAuditSchemaWait proves the orchestrator's half of AC-02 with its production wait: it keeps waiting
// on a failed first step and on a disabled trigger, proceeds once the trigger is re-enabled and against
// an EXECUTE grant the API refuses, and a cancelled wait returns while the marker read is blocked.
func TestAuditSchemaWait(t *testing.T) {
	t.Run("a failed first step keeps it waiting", func(t *testing.T) {
		f := audittest.New(t)
		_, db := setUpDatabase(t, f, true, false)
		ctx, cancel := context.WithCancel(context.Background())
		done := startWait(t, ctx, db)
		defer func() {
			// Join before t.Context is canceled and the fixture starts cleanup.
			cancel()
			select {
			case err, ok := <-done:
				if ok && err != context.Canceled {
					t.Errorf("the cancelled wait: want context canceled, got %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Error("the cancelled wait did not return within 2 seconds")
			}
		}()
		stillWaiting(t, done)
	})

	t.Run("a disabled trigger keeps it waiting until it is re-enabled", func(t *testing.T) {
		f := audittest.New(t)
		name, db := setUpDatabase(t, f, false, true)
		if err := f.Exec(name, audittest.Superuser, `ALTER TABLE public.audit_logs DISABLE TRIGGER audit_logs_chain`); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := startWait(t, ctx, db)
		err := models.MigrateAuditIntegrity(context.Background(), db)
		if err == nil || !strings.Contains(err.Error(), "audit_logs_chain") {
			t.Fatalf("the API start: want a failure naming the trigger, got %v", err)
		}
		var enabled string
		db.Raw(`SELECT tgenabled::text FROM pg_trigger WHERE tgname = 'audit_logs_chain'`).Scan(&enabled)
		if enabled != "D" {
			t.Fatalf("the refused start changed the trigger: tgenabled %s", enabled)
		}
		stillWaiting(t, done)
		if err := f.Exec(name, audittest.Superuser, `ALTER TABLE public.audit_logs ENABLE TRIGGER audit_logs_chain`); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("the wait: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the orchestrator did not proceed once the trigger was re-enabled")
		}
	})

	t.Run("an EXECUTE grant the API refuses lets it proceed", func(t *testing.T) {
		f := audittest.New(t)
		name, db := setUpDatabase(t, f, false, true)
		other, _ := f.RoleName(name, audittest.Other)
		if err := f.Exec(name, audittest.Superuser, `GRANT EXECUTE ON FUNCTION public.audit_logs_chain() TO "`+other+`"`); err != nil {
			t.Fatal(err)
		}
		if err := models.MigrateAuditIntegrity(context.Background(), db); err == nil {
			t.Fatal("the API started against an EXECUTE grant")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := <-startWait(t, ctx, db); err != nil {
			t.Fatalf("the wait: %v", err)
		}
	})

	t.Run("a stop signal cancels a blocked marker read", func(t *testing.T) {
		f := audittest.New(t)
		name, db := setUpDatabase(t, f, false, true)
		holder, err := f.Open(name, audittest.Superuser)
		if err != nil {
			t.Fatal(err)
		}
		sqlDB, _ := holder.DB()
		conn, err := sqlDB.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		tx, err := conn.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(context.Background(), `LOCK TABLE public.audit_schema_version IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := startWait(t, ctx, db)
		watcher, _ := f.Open(name, audittest.Superuser)
		deadline := time.Now().Add(10 * time.Second)
		for {
			var n int64
			watcher.Raw(`SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'audit_schema_version' AND NOT l.granted`).Scan(&n)
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the marker read never waited on the lock")
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("the cancelled wait did not return within 2 seconds")
		}
		var waiting int64
		watcher.Raw(`SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'audit_schema_version' AND l.granted AND l.mode = 'AccessExclusiveLock'`).Scan(&waiting)
		if waiting != 1 {
			t.Fatal("the lock was released before the wait returned")
		}
	})
}

// TestAuditSchemaConfig proves the orchestrator's part of AC-01: with DATABASE_SCHEMA=audit_a its
// configuration reader configures audit_a and its schema wait finds nothing missing in a database set
// up under audit_a. The audit schema is process-wide, so the case runs in a process of its own.
func TestAuditSchemaConfig(t *testing.T) {
	if dsn := os.Getenv("AUDIT_TEST_DSN"); dsn != "" {
		if err := configureAuditSchema(os.Getenv); err != nil {
			t.Fatal(err)
		}
		if got := models.AuditSchema(); got != "audit_a" {
			t.Fatalf("configured %q", got)
		}
		dialector, err := dbtest.Dialector(dsn)
		if err != nil {
			t.Fatal(err)
		}
		db, err := dbtest.OpenDialector(t, dialector, &gorm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		if s, err := db.DB(); err == nil {
			defer func(s *sql.DB) { _ = s.Close() }(s)
		}
		if err := models.AutoMigrate(db); err != nil {
			t.Fatal(err)
		}
		if err := models.MigrateAuditIntegrity(context.Background(), db); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := waitForSchema(ctx, func(checkCtx context.Context) ([]string, error) {
			return models.MissingSchema(db.WithContext(checkCtx))
		}, auditSchemaWaitTiming, t.Logf); err != nil {
			t.Fatalf("the wait: %v", err)
		}
		return
	}
	f := audittest.New(t)
	name := f.Database(true)
	if err := f.Exec(name, audittest.App, `CREATE SCHEMA audit_a`); err != nil {
		t.Fatal(err)
	}
	dsn, _ := f.DSN(name, audittest.App)
	cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run", "^TestAuditSchemaConfig$", "-test.count=1", "-test.v") //nolint:gosec // re-executes this test binary
	cmd.Env = append(os.Environ(), "AUDIT_TEST_DSN="+dsn, "DATABASE_SCHEMA=audit_a")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("subprocess failed: %v\n%s", err, out)
	}
}
