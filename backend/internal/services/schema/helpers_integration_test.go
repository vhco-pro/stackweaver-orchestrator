// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// baselineCoreTag is the last core tag published before this feature: the previous release's models.
const baselineCoreTag = "core/v0.634.0"

// throwaway is an empty database of the test's own, dropped when the test ends. Every test here
// migrates a database nobody else uses: TEST_DATABASE_URL may name a development database with no
// backup.
func throwaway(t *testing.T) *gorm.DB {
	t.Helper()
	return dbtest.Throwaway(t, "sw_schema_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
}

// databaseURL is TEST_DATABASE_URL pointed at db's own database, for child processes.
func databaseURL(t *testing.T, db *gorm.DB) *url.URL {
	t.Helper()
	var name string
	if err := db.Raw("SELECT current_database()").Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u
}

// openAgain opens a second pool on db's database, for a concurrent migrator.
func openAgain(t *testing.T, db *gorm.DB) *gorm.DB {
	t.Helper()
	other, err := dbtest.Open(t, databaseURL(t, db).String(), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return other
}

// migrateBaseline migrates db with the models of baselineCoreTag: it extracts that tag's core module
// and runs testdata/baselinemigrate inside it, in its own process.
func migrateBaseline(t *testing.T, db *gorm.DB) {
	t.Helper()
	top, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("locating the repository: %v", err)
	}
	root := strings.TrimSpace(string(top))
	// A shallow or tagless clone lacks the tag: fetch exactly that tag before giving up.
	if exec.CommandContext(t.Context(), "git", "-C", root, "rev-parse", "--verify", "--quiet", baselineCoreTag+"^{commit}").Run() != nil { //nolint:gosec // G204: the test's own repository and tag
		fetch := []string{"-C", root, "fetch", "origin", "tag", baselineCoreTag, "--no-tags", "--depth=1"}
		if out, err := exec.CommandContext(t.Context(), "git", fetch...).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own repository and tag
			t.Fatalf("the baseline core tag %s is missing and fetching it failed (git %s): %v: %s", baselineCoreTag, strings.Join(fetch, " "), err, out)
		}
	}
	dir := t.TempDir()
	archive := exec.CommandContext(t.Context(), "sh", "-c", `git -C "$1" archive "$2" core | tar -x -C "$3"`, "sh", root, baselineCoreTag, dir) //nolint:gosec // G204: the test's own repository and tag
	if out, err := archive.CombinedOutput(); err != nil {
		t.Fatalf("extracting core at %s: %v: %s", baselineCoreTag, err, out)
	}
	core := filepath.Join(dir, "core")
	prog := filepath.Join(core, "internal", "baselinemigrate")
	if err := os.MkdirAll(prog, 0o750); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join("testdata", "baselinemigrate", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prog, "main.go"), src, 0o600); err != nil { //nolint:gosec // G703: the test's own temporary directory
		t.Fatal(err)
	}
	run := exec.CommandContext(t.Context(), "go", "run", "./internal/baselinemigrate", databaseURL(t, db).String()) //nolint:gosec // G204: the test's own program
	run.Dir = core
	run.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("migrating with the models of %s: %v: %s", baselineCoreTag, err, out)
	}
}

// preMarkerSchema is the previous release's schema without the four marker columns, which is what a
// release older than those columns left: every marker step is pending on it.
func preMarkerSchema(t *testing.T, db *gorm.DB) {
	t.Helper()
	migrateBaseline(t, db)
	for _, ddl := range []string{
		`ALTER TABLE ansible_jobs DROP COLUMN queued_at`,
		`ALTER TABLE ansible_jobs DROP COLUMN notified_started_at`,
		`ALTER TABLE ansible_jobs DROP COLUMN notified_finished_at`,
		`ALTER TABLE ansible_workflow_jobs DROP COLUMN notified_started_at`,
		`ALTER TABLE ansible_workflow_jobs DROP COLUMN notified_finished_at`,
		`ALTER TABLE runs DROP COLUMN run_triggers_fired_at`,
		`ALTER TABLE variable_sets DROP COLUMN global`,
	} {
		mustExec(t, db, ddl)
	}
}

func mustExec(t *testing.T, db *gorm.DB, sql string, args ...any) {
	t.Helper()
	if err := db.Exec(sql, args...).Error; err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func scalar[T any](t *testing.T, db *gorm.DB, sql string, args ...any) T {
	t.Helper()
	var v T
	if err := db.Raw(sql, args...).Scan(&v).Error; err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// ledger returns the recorded step names.
func ledger(t *testing.T, db *gorm.DB) map[string]bool {
	t.Helper()
	got := map[string]bool{}
	if ok := scalar[bool](t, db, `SELECT to_regclass('schema_migration_steps') IS NOT NULL`); !ok {
		return got
	}
	for _, n := range scalarSlice(t, db, `SELECT name FROM schema_migration_steps`) {
		got[n] = true
	}
	return got
}

func scalarSlice(t *testing.T, db *gorm.DB, sql string, args ...any) []string {
	t.Helper()
	var v []string
	if err := db.Raw(sql, args...).Scan(&v).Error; err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// counter counts recorded step executions across migrators through the test hook.
type counter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *counter) hook(point string) error {
	if name, ok := strings.CutPrefix(point, "in:"); ok {
		c.mu.Lock()
		if c.n == nil {
			c.n = map[string]int{}
		}
		c.n[name]++
		c.mu.Unlock()
	}
	return nil
}

func (c *counter) get(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[name]
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// lockWaiters counts migrating sessions that asked for the migration lock and do not hold it.
func lockWaiters(t *testing.T, db *gorm.DB) int {
	t.Helper()
	return scalar[int](t, db, `SELECT count(*) FROM pg_stat_activity a
		WHERE a.application_name = ? AND a.datname = current_database() AND a.query LIKE '%pg_try_advisory_lock%'
		  AND NOT EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted
		    AND ((l.classid::bigint << 32) | l.objid::bigint) = hashtextextended(?, 0))`, ApplicationName, lockKey)
}

// The child process: the parent re-executes this test binary with these variables, and the child
// runs Migrate with a hook that stops at the named point, prints it and blocks until killed.
const (
	childDSN     = "STACKWEAVER_SCHEMA_CHILD_DSN"
	childPoint   = "STACKWEAVER_SCHEMA_CHILD_POINT"
	childVersion = "STACKWEAVER_SCHEMA_CHILD_VERSION"
)

func TestChildMigrate(t *testing.T) {
	dsn := os.Getenv(childDSN)
	if dsn == "" {
		t.Skip("run only as a child of a kill test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	stop := os.Getenv(childPoint)
	if v := os.Getenv(childVersion); v != "" {
		versionOverride = v
	}
	err = Migrate(context.Background(), db, Options{hook: func(point string) error {
		if point == stop {
			fmt.Println("AT " + point)
			select {} // blocks until the parent kills this process
		}
		return nil
	}})
	t.Fatalf("migration finished before %s: %v", stop, err)
}

// killAt runs a child migration on db's database and kills it with SIGKILL once it reaches point.
func killAt(t *testing.T, db *gorm.DB, point string) {
	t.Helper()
	killAtVersion(t, db, point, "")
}

// killAtVersion is killAt with the child built at schema version override ("" for this release's).
func killAtVersion(t *testing.T, db *gorm.DB, point, override string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestChildMigrate$", "-test.v", "-test.count=1") //nolint:gosec // G204: os.Args[0] is this test binary
	cmd.Env = append(os.Environ(), childDSN+"="+databaseURL(t, db).String(), childPoint+"="+point, childVersion+"="+override)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reached := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "AT "+point) {
				reached <- true
				return
			}
		}
		reached <- false
	}()
	select {
	case ok := <-reached:
		if !ok {
			_ = cmd.Wait()
			t.Fatalf("the child migration ended before %s", point)
		}
	case <-time.After(5 * time.Minute):
		t.Fatalf("the child migration did not reach %s", point)
	}
	_ = cmd.Process.Signal(syscall.SIGKILL)
	_ = cmd.Wait()
	// The server ends the killed session when it notices the closed socket.
	waitFor(t, "the killed session to end", func() bool {
		return scalar[int](t, db, `SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND datname = current_database()`, ApplicationName) == 0
	})
}
