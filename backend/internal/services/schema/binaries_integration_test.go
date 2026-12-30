// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// testEncryptionKey is a valid key for the built binaries; nothing it encrypts outlives the test.
const testEncryptionKey = "0000000000000000000000000000000000000000000000000000000000000001"

var (
	buildMu sync.Mutex
	built   = map[string]string{}
)

// TestMain removes what binary built, about 90 MB for each program.
func TestMain(m *testing.M) {
	code := m.Run()
	for _, path := range built {
		_ = os.RemoveAll(filepath.Dir(path))
	}
	os.Exit(code)
}

// binary builds ../../../cmd/<name> once per schema version override ("" for the release value).
func binary(t *testing.T, name, override string) string {
	t.Helper()
	buildMu.Lock()
	defer buildMu.Unlock()
	key := name + "@" + override
	if path, ok := built[key]; ok {
		return path
	}
	dir, err := os.MkdirTemp("", "sw-schema-bin-")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	args := []string{"build", "-o", path}
	if override != "" {
		args = append(args, "-ldflags", "-X github.com/michielvha/stackweaver/backend/internal/services/schema.versionOverride="+override)
	}
	args = append(args, "../../../cmd/"+name)
	if out, err := exec.CommandContext(context.Background(), "go", args...).CombinedOutput(); err != nil { //nolint:gosec // G204: the test's own packages
		t.Fatalf("building %s: %v: %s", name, err, out)
	}
	built[key] = path
	return path
}

// testKeyring holds the key the built binaries start with.
func testKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	key, err := crypto.DeriveKey(testEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := crypto.NewKeyring(key)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// databaseEnv is the environment both binaries read their database from.
func databaseEnv(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	u := databaseURL(t, db)
	pw, _ := u.User.Password()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	return []string{
		"DATABASE_HOST=" + u.Hostname(), "DATABASE_PORT=" + port, "DATABASE_USER=" + u.User.Username(),
		"DATABASE_PASSWORD=" + pw, "DATABASE_NAME=" + strings.TrimPrefix(u.Path, "/"), "DATABASE_SSLMODE=disable",
		"ENCRYPTION_KEY=" + testEncryptionKey, "CONFIG_PATH=", "STACKWEAVER_ENV_FILE=", "SERVER_PORT=0",
	}
}

type result struct {
	code           int
	stdout, stderr string
}

func runBinary(t *testing.T, path string, env []string, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: the test's own binary
	cmd.Env = append(os.Environ(), env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running %s: %v", path, err)
	}
	return result{code, out.String(), errb.String()}
}

// snapshot is the catalogue and a digest of every table's row values, to show a run changed nothing.
func snapshot(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(dumpCatalogue(t, db))
	for _, table := range scalarSlice(t, db, `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() ORDER BY 1`) {
		fmt.Fprintf(&b, "%s %s\n", table, scalar[string](t, db, fmt.Sprintf(`SELECT md5(COALESCE(string_agg(x::text, '|' ORDER BY x::text), '')) FROM %q x`, table)))
	}
	if scalar[bool](t, db, `SELECT to_regclass('schema_version') IS NOT NULL`) {
		fmt.Fprint(&b, scalarSlice(t, db, `SELECT version || '/' || in_progress_version FROM schema_version`))
	}
	return b.String()
}

// TestBuiltBinariesRefuseANewerSchema (AC-06): the server and migrate exit non-zero naming both
// versions, on stdout through the logger and on stderr respectively, and change nothing.
func TestBuiltBinariesRefuseANewerSchema(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	w := seedWorld(t, db)
	w.run(t, db, "failed", "plan_and_apply", time.Now()) // a migration would rewrite its status
	mustExec(t, db, `UPDATE schema_version SET version = ?`, baseVersion+1)
	before := snapshot(t, db)
	want := []string{fmt.Sprintf("version %d", baseVersion+1), fmt.Sprintf("version %d", baseVersion)}

	server := runBinary(t, binary(t, "api", ""), databaseEnv(t, db))
	if server.code == 0 || !containsAll(server.stdout, want) {
		t.Errorf("server: exit %d, stdout %q; want non-zero naming both versions", server.code, server.stdout)
	}
	migrate := runBinary(t, binary(t, "api", ""), databaseEnv(t, db), "migrate")
	if migrate.code == 0 || !containsAll(migrate.stderr, want) {
		t.Errorf("migrate: exit %d, stderr %q; want non-zero naming both versions", migrate.code, migrate.stderr)
	}
	if snapshot(t, db) != before {
		t.Error("a refused binary changed the database")
	}
}

func containsAll(s string, subs []string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// TestBuiltMigrateCommand (AC-08): migrate creates uuid-ossp, migrates an empty database to the
// golden catalogue, publishes the version and exits 0; run again it keeps the same state.
func TestBuiltMigrateCommand(t *testing.T) {
	db := throwaway(t)
	mustExec(t, db, `DROP EXTENSION "uuid-ossp"`)
	migrate := func(run int) {
		t.Helper()
		if r := runBinary(t, binary(t, "api", ""), databaseEnv(t, db), "migrate"); r.code != 0 {
			t.Fatalf("run %d: exit %d: %s", run, r.code, r.stderr)
		}
	}
	migrate(1)
	if !scalar[bool](t, db, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'uuid-ossp')`) {
		t.Error("migrate did not create uuid-ossp")
	}
	stable := func() string { // everything but the ledger and version timestamps
		return dumpCatalogue(t, db) + strings.Join(scalarSlice(t, db, `SELECT name FROM schema_migration_steps ORDER BY 1`), ",") +
			fmt.Sprint(scalar[int](t, db, `SELECT version FROM schema_version`))
	}
	first, firstAt := stable(), scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`)
	migrate(2)
	if stable() != first {
		t.Error("the second migrate changed the catalogue, ledger or version")
	}
	if !scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`).After(firstAt) {
		t.Error("the second migrate did not rerun: migrated_at did not advance")
	}
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	fresh := string(golden)
	fresh = fresh[strings.Index(fresh, "== fresh\n")+len("== fresh\n") : strings.Index(fresh, "== upgraded")]
	if dumpCatalogue(t, db) != fresh {
		t.Error("migrate's catalogue differs from the golden fresh catalogue")
	}
	if v, _, _ := RecordedVersion(t.Context(), db); v != baseVersion {
		t.Errorf("published version %d, want %d", v, baseVersion)
	}
}

// TestBuiltBinariesStopOnALateFailure (AC-16): a mandatory step failing late, through a real failing
// statement, leaves the published version where it was in both binaries, and a binary at the previous
// version is then refused.
func TestBuiltBinariesStopOnALateFailure(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{StateCrypto: testKeyring(t)}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `UPDATE schema_version SET version = 2, in_progress_version = 2`)
	w := seedWorld(t, db)
	w.run(t, db, "failed", "plan_and_apply", time.Now()) // MigrateRunStatuses rewrites it to errored
	mustExec(t, db, `ALTER TABLE runs ADD CONSTRAINT sw_schema_test_no_errored CHECK (status <> 'errored') NOT VALID`)

	for _, args := range [][]string{nil, {"migrate"}} {
		r := runBinary(t, binary(t, "api", "3"), databaseEnv(t, db), args...)
		if r.code == 0 || !strings.Contains(r.stdout+r.stderr, "run_statuses") {
			t.Errorf("%v: exit %d, output %q; want a failure naming the step", args, r.code, r.stdout+r.stderr)
		}
		var row struct{ Version, InProgressVersion int }
		db.Raw(`SELECT version, in_progress_version FROM schema_version`).Scan(&row)
		if row.Version != 2 || row.InProgressVersion != 3 {
			t.Errorf("%v: version %d in progress %d, want 2 and 3", args, row.Version, row.InProgressVersion)
		}
	}
	if r := runBinary(t, binary(t, "api", "2"), databaseEnv(t, db), "migrate"); r.code == 0 || !strings.Contains(r.stderr, "version 3") {
		t.Errorf("a binary at version 2 after a failed version 3 migration: exit %d, stderr %q", r.code, r.stderr)
	}
}

// TestBuiltSkipUnversioned (AC-17): --skip-unversioned leaves an empty database and one with an empty
// version table untouched and exits 0; a newer binary migrates a lower positive version; an equal
// version reruns and keeps it.
func TestBuiltSkipUnversioned(t *testing.T) {
	skip := func(t *testing.T, db *gorm.DB) {
		t.Helper()
		before := snapshot(t, db)
		r := runBinary(t, binary(t, "api", ""), databaseEnv(t, db), "migrate", "--skip-unversioned")
		if r.code != 0 || !strings.Contains(r.stderr, "Recreate") {
			t.Errorf("exit %d, stderr %q; want 0 and the skip message", r.code, r.stderr)
		}
		if snapshot(t, db) != before {
			t.Error("the skipped run changed the database")
		}
	}
	t.Run("empty database", func(t *testing.T) { skip(t, throwaway(t)) })
	t.Run("empty version table", func(t *testing.T) {
		db := throwaway(t)
		mustExec(t, db, createVersionTable)
		skip(t, db)
	})
	t.Run("migration started but never published", func(t *testing.T) {
		db := throwaway(t)
		killAt(t, db, "in-progress")
		skip(t, db)
	})
	t.Run("lower positive version", func(t *testing.T) {
		db := throwaway(t)
		if r := runBinary(t, binary(t, "api", "2"), databaseEnv(t, db), "migrate"); r.code != 0 {
			t.Fatalf("migrating at version 2: %s", r.stderr)
		}
		if r := runBinary(t, binary(t, "api", "3"), databaseEnv(t, db), "migrate", "--skip-unversioned"); r.code != 0 {
			t.Fatalf("migrating at version 3: %s", r.stderr)
		}
		if v, _, _ := RecordedVersion(t.Context(), db); v != 3 {
			t.Errorf("version %d, want 3", v)
		}
		before := scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`)
		if r := runBinary(t, binary(t, "api", "3"), databaseEnv(t, db), "migrate", "--skip-unversioned"); r.code != 0 {
			t.Fatalf("rerunning at version 3: %s", r.stderr)
		}
		if v, _, _ := RecordedVersion(t.Context(), db); v != 3 {
			t.Errorf("version %d after an equal rerun, want 3", v)
		}
		if !scalar[time.Time](t, db, `SELECT migrated_at FROM schema_version`).After(before) {
			t.Error("the equal-version run returned early: migrated_at did not advance")
		}
	})
}

// orchestratorEnv adds an isolated Redis logical database to databaseEnv, because the orchestrator
// wakes pools through Redis once it starts, and a health port of its own, because a test may run two. Without one the test fails, so a local integration run
// cannot pass without proving the orchestrator; `make test-integration` passes the slot's. Hosted CI,
// which provisions no isolated database for it, skips.
func orchestratorEnv(t *testing.T, db *gorm.DB) []string {
	t.Helper()
	redisDB := os.Getenv("TEST_REDIS_DB")
	if redisDB == "" {
		if os.Getenv("CI") != "" {
			t.Skip("TEST_REDIS_DB not set in CI: the orchestrator needs an isolated Redis logical database")
		}
		t.Fatal("TEST_REDIS_DB not set: the orchestrator needs an isolated Redis logical database (make test-integration passes the slot's)")
	}
	var free net.ListenConfig
	l, err := free.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(l.Addr().String())
	if err := errors.Join(err, l.Close()); err != nil {
		t.Fatal(err)
	}
	return append(databaseEnv(t, db), "REDIS_HOST="+cmpOr(os.Getenv("TEST_REDIS_HOST"), "localhost"), "REDIS_DB="+redisDB,
		"ORCHESTRATOR_HEALTH_HOST="+host, "ORCHESTRATOR_HEALTH_PORT="+port)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// orchestrator starts the built orchestrator and returns a function that stops it and returns its
// output.
func startOrchestrator(t *testing.T, env []string) (*exec.Cmd, *syncBuffer) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binary(t, "orchestrator", "")) //nolint:gosec // G204: the test's own binary
	cmd.Env = append(os.Environ(), env...)
	out := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, out
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// sweepRows seeds a row for each synchronous startup sweep: a run dispatched to a retired queue and a
// pending Ansible job without a pool.
func sweepRows(t *testing.T, db *gorm.DB) (run string, job uuid.UUID) {
	t.Helper()
	w := seedWorld(t, db)
	run = w.run(t, db, "pending", "plan_and_apply", time.Time{})
	mustExec(t, db, `UPDATE runs SET dispatched_at = now() - interval '1 hour', runner_id = NULL WHERE id = ?`, run)
	job = w.job(t, db, "pending", time.Time{}, time.Time{})
	return run, job
}

func sweepsRan(t *testing.T, db *gorm.DB, run string, job uuid.UUID) (dispatchReleased, jobPooled bool) {
	t.Helper()
	dispatchReleased = !scalar[sql.NullTime](t, db, `SELECT dispatched_at FROM runs WHERE id = ?`, run).Valid
	jobPooled = scalar[bool](t, db, `SELECT agent_pool_id IS NOT NULL FROM ansible_jobs WHERE id = ?`, job)
	return dispatchReleased, jobPooled
}

// TestOrchestratorWaitsForThePublishedVersion (AC-13): the orchestrator runs no startup sweep while the
// migration is unfinished, starts once it is published, and exits when a newer version appears.
func TestOrchestratorWaitsForThePublishedVersion(t *testing.T) {
	db := throwaway(t)
	env := orchestratorEnv(t, db)
	killAt(t, db, "after:"+stepNameAutoMigrate) // tables exist, the version is not published
	// The start that was killed had registered its key before it created the tables.
	if err := repository.RegisterEncryptionKeys(db, nil, testKeyring(t)); err != nil {
		t.Fatal(err)
	}
	run, job := sweepRows(t, db)

	_, out := startOrchestrator(t, env)
	waitFor(t, "the orchestrator to wait for the schema version", func() bool {
		return strings.Contains(out.String(), "Waiting for the API to migrate")
	})
	if d, p := sweepsRan(t, db, run, job); d || p {
		t.Fatalf("a startup sweep ran before the version was published (dispatch released %v, job pooled %v)", d, p)
	}
	if err := Migrate(t.Context(), db, Options{StateCrypto: testKeyring(t)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both startup sweeps", func() bool { d, p := sweepsRan(t, db, run, job); return d && p })
	waitFor(t, "the workers to start", func() bool { return strings.Contains(out.String(), "Orchestrator started") })

	// A second orchestrator waiting on an unpublished database exits when a newer version appears.
	db2 := throwaway(t)
	env2 := orchestratorEnv(t, db2)
	killAt(t, db2, "after:"+stepNameAutoMigrate)
	run2, job2 := sweepRows(t, db2)
	cmd, out2 := startOrchestrator(t, env2)
	waitFor(t, "the second orchestrator to wait", func() bool { return strings.Contains(out2.String(), "Waiting for the API to migrate") })
	mustExec(t, db2, `UPDATE schema_version SET in_progress_version = ?`, baseVersion+1)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(out2.String(), fmt.Sprintf("version %d", baseVersion+1)) {
			t.Errorf("the orchestrator exited with %v, output %q; want non-zero naming both versions", err, out2.String())
		}
	case <-time.After(time.Minute):
		t.Fatal("the orchestrator did not exit on a newer version")
	}
	if d, p := sweepsRan(t, db2, run2, job2); d || p {
		t.Error("a refused orchestrator ran a startup sweep")
	}
}

// TestBuiltOrchestratorRefusesANewerSchema (AC-06): the orchestrator exits non-zero naming both
// versions on its log stream and runs no startup sweep.
func TestBuiltOrchestratorRefusesANewerSchema(t *testing.T) {
	db := throwaway(t)
	env := orchestratorEnv(t, db)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	run, job := sweepRows(t, db)
	mustExec(t, db, `UPDATE schema_version SET version = ?`, baseVersion+1)
	r := runBinary(t, binary(t, "orchestrator", ""), env)
	if r.code == 0 || !containsAll(r.stdout, []string{fmt.Sprintf("version %d", baseVersion+1), fmt.Sprintf("version %d", baseVersion)}) {
		t.Errorf("exit %d, stdout %q; want non-zero naming both versions", r.code, r.stdout)
	}
	if d, p := sweepsRan(t, db, run, job); d || p {
		t.Error("a refused orchestrator ran a startup sweep")
	}
}
