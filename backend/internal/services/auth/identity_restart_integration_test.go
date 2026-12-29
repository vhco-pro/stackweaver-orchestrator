// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package auth

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestIdentityLease_RecoversAfterDatabaseRestart: against a PostgreSQL 17 container the test starts,
// restarts and removes, a confirmed holder starts its next sweep within the lease plus one poll plus
// the five-second deadline, measured from the restarted server's first accepted connection (#1128,
// D4 Recovery, AC-14). The lease is three seconds and the poll one second, so the bound is nine
// seconds. It needs Docker, so it runs only with IDENTITY_PG_RESTART=1, as the Vault test does.
func TestIdentityLease_RecoversAfterDatabaseRestart(t *testing.T) {
	if os.Getenv("IDENTITY_PG_RESTART") != "1" {
		t.Skip("set IDENTITY_PG_RESTART=1 (Docker required) to run the database restart test")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("IDENTITY_PG_RESTART=1 but docker is not on PATH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()

	name := "sw-test-identity-restart-" + uuid.NewString()[:8]
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //nolint:gosec // G204: fixed docker subcommands on the test's own container
		if err != nil {
			t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// A fixed host port: a randomly published one can change when the container restarts.
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	docker("run", "-d", "--name", name, "-e", "POSTGRES_USER=test", "-e", "POSTGRES_PASSWORD=test",
		"-e", "POSTGRES_DB=sw", "-p", addr+":5432", "postgres:17")
	// Only this test's container is removed.
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), "docker", "rm", "-f", name).Run() }) //nolint:gosec // G204: removes only this test's own container
	dsn := fmt.Sprintf("postgres://test:test@%s/sw?sslmode=disable&connect_timeout=2", addr)

	var db *gorm.DB
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		var err error
		db, err = dbtest.Open(t, dsn, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
		if err == nil && db.Exec("SELECT 1").Error == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the container's database never accepted a connection: %v", err)
		}
	}
	if err := db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`).Error; err != nil {
		t.Fatal(err)
	}
	if err := schema.Migrate(ctx, db, schema.Options{}); err != nil {
		t.Fatalf("migrating: %v", err)
	}

	repo := repository.NewUserIdentityRepository(db)
	repo.Lease = 3 * time.Second
	logs := &logLines{}
	sweep := NewIdentitySweep(repo, newFakeZitadel(), nil, time.Hour, testMaxStaleness)
	sweep.logf, sweep.warnf = logs.logf, logs.logf
	sweep.pollEvery = time.Second
	sweep.Start(ctx)
	t.Cleanup(sweep.Stop)
	waitFor := func(n int, within time.Duration) bool {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if countLines(logs, ": started with") >= n {
				return true
			}
		}
		return false
	}
	if !waitFor(1, 30*time.Second) {
		t.Fatalf("no first sweep:\n%s", logs.all())
	}

	docker("restart", "-t", "1", name)
	var firstAccepted time.Time
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if db.Exec("SELECT 1").Error == nil {
			firstAccepted = time.Now()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the restarted database never accepted a connection")
		}
	}
	bound := repo.Lease + sweep.pollEvery + 5*time.Second
	if !waitFor(2, bound+2*time.Second) {
		t.Fatalf("no sweep within %s of the restarted database's first accepted connection:\n%s", bound, logs.all())
	}
	if took := time.Since(firstAccepted); took > bound {
		t.Errorf("the next sweep started %s after the first accepted connection, over the bound %s", took, bound)
	}
}
