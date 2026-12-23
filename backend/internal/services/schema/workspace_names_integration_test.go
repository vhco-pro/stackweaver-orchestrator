// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// workspacesWithoutOrganization takes a database this release migrated back to schema version 17, the
// last one that allowed a workspace name in two projects of an organization.
func workspacesWithoutOrganization(t *testing.T, db *gorm.DB) {
	t.Helper()
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`DROP TRIGGER IF EXISTS workspaces_organization ON workspaces`,
		`DROP TRIGGER IF EXISTS projects_organization_fixed ON projects`,
		`DROP FUNCTION IF EXISTS workspaces_set_organization()`,
		`DROP FUNCTION IF EXISTS projects_keep_organization()`,
		`DROP INDEX IF EXISTS idx_organization_workspace`,
		`ALTER TABLE workspaces DROP COLUMN organization_id`,
		`DELETE FROM schema_migration_steps WHERE name = 'workspace_names_in_organization'`,
		`UPDATE schema_version SET version = 17, in_progress_version = 17`,
	} {
		mustExec(t, db, sql)
	}
}

// seedWorkspace inserts a workspace with one state version, whose lineage names the workspace.
func seedWorkspace(t *testing.T, db *gorm.DB, id string, project uuid.UUID, name, createdAt string) {
	t.Helper()
	mustExec(t, db, `INSERT INTO workspaces (id, name, project_id, created_at, allow_destroy_plan, file_triggers_enabled, queue_all_runs, speculative_enabled, structured_run_output_enabled)
		VALUES (?, ?, ?, ?, true, false, false, true, true)`, id, name, project, createdAt)
	mustExec(t, db, `INSERT INTO state_versions (id, workspace_id, version, lineage) VALUES (?, ?, 1, ?)`, "sv-"+id, id, "lineage of "+id)
}

// workspaceNames maps each workspace ID to its name.
func workspaceNames(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	names := map[string]string{}
	for _, row := range scalarSlice(t, db, `SELECT id || ' ' || name FROM workspaces`) {
		id, name, _ := strings.Cut(row, " ")
		names[id] = name
	}
	return names
}

// captureLog returns what fn logs.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	logger.Init("")
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = io.Copy(&b, r)
		done <- b.String()
	}()
	defer func() {
		os.Stdout = stdout
		logger.Init("")
	}()
	fn()
	_ = w.Close()
	return <-done
}

// TestWorkspaceNamesStep_RenamesDuplicates (#1461, AC-06): upgrading a database in which projects of
// one organization share workspace names keeps every workspace, leaves a shared name with the
// workspace a lookup by name returned before, and gives each other one a free name that fits.
func TestWorkspaceNamesStep_RenamesDuplicates(t *testing.T) {
	db := throwaway(t)
	workspacesWithoutOrganization(t, db)
	org, other := uuid.New(), uuid.New()
	projects := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	mustExec(t, db, `INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled) VALUES (?, 'acme', 30, false), (?, 'other', 30, false)`, org, other)
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'p1', ?), (?, 'p2', ?), (?, 'p3', ?), (?, 'p', ?)`,
		projects[0], org, projects[1], org, projects[2], org, projects[3], other)

	long := strings.Repeat("ü", 255)
	// The oldest duplicate has the highest ID, so age and ID disagree about which is first.
	seedWorkspace(t, db, "ws-ccc", projects[0], "network", "2026-01-01")
	seedWorkspace(t, db, "ws-aaa", projects[1], "network", "2026-01-02")
	seedWorkspace(t, db, "ws-bbb", projects[2], "network", "2026-01-03")
	seedWorkspace(t, db, "ws-taken", projects[1], "network-ws-ccc", "2026-01-04")
	seedWorkspace(t, db, "ws-long1", projects[0], long, "2026-01-05")
	seedWorkspace(t, db, "ws-long2", projects[1], long, "2026-01-06")
	seedWorkspace(t, db, "ws-other", projects[3], "network", "2026-01-07")
	seedWorkspace(t, db, "ws-single", projects[0], "single", "2026-01-08")

	// The lookup of the release at version 17: this release's reads the column that release lacks.
	before := map[string]string{}
	for _, name := range []string{"network", long} {
		before[name] = scalar[string](t, db, `SELECT workspaces.id FROM workspaces JOIN projects ON workspaces.project_id = projects.id
			JOIN organizations ON projects.organization_id = organizations.id
			WHERE organizations.name = 'acme' AND workspaces.name = ? ORDER BY workspaces.id LIMIT 1`, name)
	}

	log := captureLog(t, func() {
		if err := Migrate(t.Context(), db, Options{}); err != nil {
			t.Error(err)
		}
	})

	repo := repository.NewWorkspaceRepository(db)
	for name, id := range before {
		if ws, err := repo.GetByOrganizationAndName("acme", name); err != nil || ws.ID != id {
			t.Errorf("a lookup of %.20q returns %v (%v), want %s as before", name, ws, err, id)
		}
	}
	want := map[string]string{
		"ws-aaa": "network", "ws-bbb": "network-ws-bbb", "ws-ccc": "network-ws-ccc-2", "ws-taken": "network-ws-ccc",
		"ws-long1": long, "ws-long2": strings.Repeat("ü", 255-len("-ws-long2")) + "-ws-long2",
		"ws-other": "network", "ws-single": "single",
	}
	got := workspaceNames(t, db)
	if len(got) != len(want) {
		t.Errorf("%d workspaces after the upgrade, want %d", len(got), len(want))
	}
	for id, name := range want {
		if got[id] != name {
			t.Errorf("%s is named %q, want %q", id, got[id], name)
		}
		if state := scalar[string](t, db, `SELECT lineage FROM state_versions WHERE workspace_id = ?`, id); state != "lineage of "+id {
			t.Errorf("%s has the state %q", id, state)
		}
	}

	renamed := map[string]string{"ws-bbb": projects[2].String(), "ws-ccc": projects[0].String(), "ws-long2": projects[1].String()}
	lines := 0
	for line := range strings.Lines(log) {
		if !strings.Contains(line, "Renamed workspace") {
			continue
		}
		lines++
		var entry struct{ Level, Msg string }
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("reading the log line %q: %v", line, err)
		}
		if !strings.HasPrefix(strings.ToUpper(entry.Level), "WARN") {
			t.Errorf("a rename is logged at level %s, want a warning", entry.Level)
		}
		for id, project := range renamed {
			if !strings.Contains(entry.Msg, "workspace "+id+" ") {
				continue
			}
			for _, part := range []string{org.String(), project, want[id]} {
				if !strings.Contains(entry.Msg, part) {
					t.Errorf("the log line of %s does not name %.40q: %s", id, part, entry.Msg)
				}
			}
			delete(renamed, id)
		}
	}
	if lines != 3 || len(renamed) != 0 {
		t.Errorf("%d renames are logged, want 3; missing: %v", lines, renamed)
	}
}

// TestWorkspaceNamesStep_InterruptedFinishes (#1461, AC-07): a step that fails after the renames
// leaves everything as it was, the next start finishes it, and a further start changes nothing.
func TestWorkspaceNamesStep_InterruptedFinishes(t *testing.T) {
	db := throwaway(t)
	workspacesWithoutOrganization(t, db)
	w := seedWorld(t, db)
	second := uuid.New()
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'p2', ?)`, second, w.org)
	seedWorkspace(t, db, "ws-zzz", second, "w", "2026-01-01")
	installed := func() int {
		return scalar[int](t, db, `SELECT (SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_organization_workspace')
			+ (SELECT count(*) FROM pg_trigger WHERE tgname IN ('workspaces_organization', 'projects_organization_fixed'))`)
	}

	interrupted := errors.New("interrupted")
	err := Migrate(t.Context(), db, Options{hook: func(point string) error {
		if point == "in:workspace_names_in_organization" {
			return interrupted
		}
		return nil
	}})
	if !errors.Is(err, interrupted) {
		t.Fatalf("Migrate = %v, want the interruption", err)
	}
	if names := workspaceNames(t, db); names[w.workspace] != "w" || names["ws-zzz"] != "w" {
		t.Errorf("the interrupted step left the names %v", names)
	}
	if n := installed(); n != 0 {
		t.Errorf("the interrupted step left %d indexes and triggers", n)
	}
	if ledger(t, db)["workspace_names_in_organization"] {
		t.Error("the interrupted step is recorded")
	}
	if got := scalar[int](t, db, `SELECT version FROM schema_version`); got != 17 {
		t.Errorf("the interrupted migration published version %d", got)
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if names := workspaceNames(t, db); names[w.workspace] != "w" || names["ws-zzz"] != "w-ws-zzz" {
		t.Errorf("the finished step left the names %v", names)
	}
	if n := installed(); n != 3 {
		t.Errorf("%d of the index and the two triggers exist", n)
	}
	catalogue, names := dumpCatalogue(t, db), workspaceNames(t, db)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if dumpCatalogue(t, db) != catalogue {
		t.Error("starting again changed the catalogue")
	}
	for id, name := range workspaceNames(t, db) {
		if names[id] != name {
			t.Errorf("starting again renamed %s from %q to %q", id, names[id], name)
		}
	}
}
