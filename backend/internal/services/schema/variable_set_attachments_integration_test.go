// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

// Before a project-owned variable set applied only where it is attached, it applied to every workspace
// and job of its project, whatever was attached to it. An upgrade keeps that reach for the sets that
// exist, and a later migration leaves alone what their owners changed since.
func TestUpgradeKeepsTheReachOfProjectOwnedSets(t *testing.T) {
	for name, previous := range map[string]func(t *testing.T, db *gorm.DB){
		"from a release without the ledger": preMarkerSchema,
		"from the release before the step": func(t *testing.T, db *gorm.DB) {
			t.Helper()
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}
			mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name = ?`, stepProjectOwnedSets)
			mustExec(t, db, `UPDATE schema_version SET version = ?, in_progress_version = ?`, baseVersion-1, baseVersion-1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := throwaway(t)
			previous(t, db)
			w := seedWorld(t, db)
			other := uuid.New()
			mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'other', ?)`, other, w.org)
			workspaces := []string{w.workspace, "ws-sibling", "ws-elsewhere"}
			for id, project := range map[string]uuid.UUID{"ws-sibling": w.project, "ws-elsewhere": other} {
				mustExec(t, db, `INSERT INTO workspaces (id, name, project_id, allow_destroy_plan, file_triggers_enabled, queue_all_runs, speculative_enabled, structured_run_output_enabled)
					VALUES (?, ?, ?, true, false, false, true, true)`, id, id, project)
			}
			for _, id := range []string{"varset-unattached", "varset-one-workspace", "varset-elsewhere", "varset-attached"} {
				mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope) VALUES (?, ?, ?, ?, 'project')`, id, id, w.org, w.project)
			}
			mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, scope) VALUES ('varset-organization', 'o', ?, 'organization')`, w.org)
			// Create stored these attachments and nothing read them.
			mustExec(t, db, `INSERT INTO variable_set_workspaces (variable_set_id, workspace_id) VALUES ('varset-one-workspace', ?), ('varset-elsewhere', 'ws-elsewhere'), ('varset-organization', ?)`, w.workspace, w.workspace)
			mustExec(t, db, `INSERT INTO variable_set_projects (variable_set_id, project_id) VALUES ('varset-elsewhere', ?), ('varset-attached', ?)`, other, w.project)

			owned := func(sets []models.VariableSet, err error) []string {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				ids := []string{}
				for _, vs := range sets {
					if vs.ProjectID != nil {
						ids = append(ids, vs.ID)
					}
				}
				slices.Sort(ids)
				return ids
			}
			// The rule of the releases before: the set's project is the workspace's project.
			const reach = `SELECT vs.id FROM variable_sets vs JOIN workspaces w ON w.project_id = vs.project_id WHERE w.id = ? ORDER BY vs.id`
			before := map[string][]string{}
			for _, ws := range workspaces {
				before[ws] = scalarSlice(t, db, reach, ws)
			}
			if len(before[w.workspace]) != 4 || len(before["ws-elsewhere"]) != 0 {
				t.Fatalf("the seed does not cover the case: %v", before)
			}

			// All four sets give one key, and two priority sets another. Among a project's sets the first name
			// won, so the ones with a workspace list lose: varset-attached sorts first.
			for i, id := range []string{"varset-unattached", "varset-one-workspace", "varset-elsewhere", "varset-attached"} {
				mustExec(t, db, `INSERT INTO variable_set_variables (id, variable_set_id, key, value, category) VALUES (?, ?, 'region', ?, 'terraform')`, fmt.Sprintf("var-region-%d", i), id, id)
			}
			for _, id := range []string{"varset-pa", "varset-pb"} {
				mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope, priority) VALUES (?, ?, ?, ?, 'project', true)`, id, id, w.org, w.project)
				mustExec(t, db, `INSERT INTO variable_set_variables (id, variable_set_id, key, value, category) VALUES (?, ?, 'zone', ?, 'terraform')`, "var-"+id, id, id)
			}
			mustExec(t, db, `INSERT INTO variable_set_workspaces (variable_set_id, workspace_id) VALUES ('varset-pb', ?)`, w.workspace)
			for _, ws := range workspaces {
				before[ws] = scalarSlice(t, db, reach, ws)
			}
			// An organization's sets meet the project's on two more keys, and two of the project's sets share a
			// name.
			for _, s := range []struct {
				id, name        string
				owned, priority bool
			}{
				{"varset-ea", "equal", true, false},
				{"varset-eb", "equal", true, false},
				{"varset-org", "a-org", false, false},
				{"varset-org-priority", "z-org", false, true},
			} {
				owner := any(nil)
				if s.owned {
					owner = w.project
				}
				mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope, priority) VALUES (?, ?, ?, ?, ?, ?)`,
					s.id, s.name, w.org, owner, map[bool]string{true: "project", false: "organization"}[s.owned], s.priority)
			}
			// Without the column the upgrade derives it: an organization's set attached to nothing is global. An
			// owned set stored as global reached no further than its project.
			if scalar[int](t, db, `SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'variable_sets' AND column_name = 'global'`) == 1 {
				mustExec(t, db, `UPDATE variable_sets SET global = true WHERE id IN ('varset-org-priority', 'varset-unattached')`)
			}
			mustExec(t, db, `INSERT INTO variable_set_projects (variable_set_id, project_id) VALUES ('varset-org', ?)`, w.project)
			mustExec(t, db, `INSERT INTO variable_set_workspaces (variable_set_id, workspace_id) VALUES ('varset-eb', ?)`, w.workspace)
			for key, sets := range map[string][]string{
				"equal":  {"varset-ea", "varset-eb"},
				"shared": {"varset-org", "varset-ea"},
				"urgent": {"varset-org-priority", "varset-pa"},
			} {
				for _, id := range sets {
					for _, category := range []string{"terraform", "env"} {
						mustExec(t, db, `INSERT INTO variable_set_variables (id, variable_set_id, key, value, category) VALUES (?, ?, ?, ?, ?)`,
							"var-"+uuid.NewString()[:12], id, map[string]string{"terraform": key, "env": "JOB_" + key}[category], id, category)
					}
				}
			}
			for _, ws := range workspaces {
				before[ws] = scalarSlice(t, db, reach, ws)
			}
			wantValues := map[string]string{"ws-elsewhere urgent": "varset-org-priority"}
			for _, ws := range []string{w.workspace, "ws-sibling"} {
				wantValues[ws+" equal"] = "varset-ea"            // the first ID of two equal names
				wantValues[ws+" shared"] = "varset-ea"           // the project's set is narrower
				wantValues[ws+" urgent"] = "varset-org-priority" // among priority sets the broader one wins
			}
			// Jobs go by name: the first ordinary set and the last priority set win.
			wantJob := map[string]string{"JOB_equal": "varset-ea", "JOB_shared": "varset-org", "JOB_urgent": "varset-org-priority"}
			for _, ws := range workspaces {
				for _, kv := range scalarSlice(t, db, `SELECT DISTINCT ON (v.key) v.key || '=' || v.value FROM variable_sets vs
					JOIN workspaces w ON w.project_id = vs.project_id JOIN variable_set_variables v ON v.variable_set_id = vs.id
					WHERE w.id = ? AND v.key IN ('region', 'zone') ORDER BY v.key, vs.name`, ws) {
					key, value, _ := strings.Cut(kv, "=")
					wantValues[ws+" "+key] = value
				}
			}
			if wantValues[w.workspace+" region"] != "varset-attached" || wantValues[w.workspace+" zone"] != "varset-pa" {
				t.Fatalf("the seed does not cover the conflict: %v", wantValues)
			}

			// What the step logs, read in a transaction that is rolled back.
			tx := db.Begin()
			removed, err := removeUnreadAttachments(tx)
			tx.Rollback()
			if err != nil {
				t.Fatal(err)
			}
			slices.SortFunc(removed, func(a, b unreadAttachment) int { return strings.Compare(a.SetID+a.Type, b.SetID+b.Type) })
			if want := []unreadAttachment{
				{"varset-eb", "equal", "workspace", w.workspace},
				{"varset-elsewhere", "varset-elsewhere", "project", other.String()},
				{"varset-elsewhere", "varset-elsewhere", "workspace", "ws-elsewhere"},
				{"varset-one-workspace", "varset-one-workspace", "workspace", w.workspace},
				{"varset-pb", "varset-pb", "workspace", w.workspace},
			}; !slices.Equal(removed, want) {
				t.Errorf("the step reports %v removed, want %v", removed, want)
			}

			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}
			sets := repository.NewVariableSetRepository(db)
			svc := variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(db), sets, repository.NewWorkspaceRepository(db), nil)
			values := func() map[string]string {
				t.Helper()
				got := map[string]string{}
				for _, ws := range workspaces {
					vars, err := svc.GetVariablesWithMetaForRun(t.Context(), ws)
					if err != nil {
						t.Fatal(err)
					}
					for _, key := range []string{"region", "zone", "equal", "shared", "urgent"} {
						if v, ok := vars[key]; ok {
							got[ws+" "+key] = v.Value
						}
					}
				}
				return got
			}
			for _, ws := range workspaces {
				if after := owned(sets.ListByWorkspace(ws)); !slices.Equal(after, before[ws]) {
					t.Errorf("%s receives %v after the upgrade, want %v", ws, after, before[ws])
				}
			}
			if after := owned(sets.ListByProject(w.project)); !slices.Equal(after, before[w.workspace]) {
				t.Errorf("the project's jobs receive %v after the upgrade, want %v", after, before[w.workspace])
			}
			if n := scalar[int](t, db, `SELECT count(*) FROM variable_set_projects WHERE variable_set_id = 'varset-organization'`); n != 0 {
				t.Error("an organization-owned set was attached to a project")
			}

			if after := values(); !maps.Equal(after, wantValues) {
				t.Errorf("runs receive %v after the upgrade, want %v", after, wantValues)
			}
			job, _, err := svc.GetVariablesForAnsibleJob(t.Context(), w.project, nil, nil, nil, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			for key, want := range wantJob {
				if job[key] != want {
					t.Errorf("a job receives %s = %v after the upgrade, want %s", key, job[key], want)
				}
			}
			if links := scalarSlice(t, db, `SELECT p.variable_set_id FROM variable_set_projects p JOIN variable_sets s ON s.id = p.variable_set_id WHERE s.project_id <> p.project_id`); len(links) != 0 {
				t.Errorf("%v are still linked to a project that does not own them", links)
			}
			if n := scalar[int](t, db, `SELECT count(*) FROM variable_set_projects WHERE variable_set_id = 'varset-org'`); n != 1 {
				t.Error("the organization-owned set lost its project")
			}
			if n := scalar[int](t, db, `SELECT count(*) FROM variable_set_workspaces WHERE variable_set_id <> 'varset-organization'`); n != 0 {
				t.Errorf("%d workspace attachments that had no effect are left", n)
			}
			if n := scalar[int](t, db, `SELECT count(*) FROM variable_set_workspaces WHERE variable_set_id = 'varset-organization'`); n != 1 {
				t.Error("the organization-owned set lost its workspace")
			}

			// The owner narrows one set and creates another without attachments.
			if err := sets.RemoveProject("varset-one-workspace", w.project); err != nil {
				t.Fatal(err)
			}
			mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope) VALUES ('varset-new', 'n', ?, ?, 'project')`, w.org, w.project)
			if err := Migrate(t.Context(), db, Options{}); err != nil {
				t.Fatal(err)
			}
			if got, want := owned(sets.ListByWorkspace("ws-sibling")), []string{"varset-attached", "varset-ea", "varset-eb", "varset-elsewhere", "varset-pa", "varset-pb", "varset-unattached"}; !slices.Equal(got, want) {
				t.Errorf("the sibling workspace receives %v after a second migration, want %v", got, want)
			}
		})
	}
}

// The log names each attachment the upgrade removed, and only once it is removed: an attempt that fails
// rolls back and logs nothing.
func TestUpgradeLogsRemovedAttachmentsAfterCommit(t *testing.T) {
	db := throwaway(t)
	preMarkerSchema(t, db)
	w := seedWorld(t, db)
	mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope) VALUES ('varset-logged', 'logged', ?, ?, 'project')`, w.org, w.project)
	mustExec(t, db, `INSERT INTO variable_set_workspaces (variable_set_id, workspace_id) VALUES ('varset-logged', ?)`, w.workspace)

	out, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = out
	logger.Init("info")
	t.Cleanup(func() {
		os.Stdout = stdout
		logger.Init("")
		_ = out.Close()
	})
	logged := func() int {
		t.Helper()
		data, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(data), "varset-logged")
	}

	stopped := errors.New("stopped")
	if err := Migrate(t.Context(), db, Options{hook: func(point string) error {
		if point == "in:"+stepProjectOwnedSets {
			return stopped
		}
		return nil
	}}); !errors.Is(err, stopped) {
		t.Fatalf("Migrate = %v, want the stop", err)
	}
	if n := logged(); n != 0 {
		t.Errorf("the attempt that rolled back logged %d removal(s)", n)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if n := logged(); n != 1 {
		t.Errorf("the upgrade logged the removal %d time(s), want 1", n)
	}
}

// Only an organization's set can be global. An owned set stored as global is stored as not global on
// upgrade, so it would not start to apply everywhere if it lost its owner.
func TestUpgradeClearsGlobalOnProjectOwnedSets(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	w := seedWorld(t, db)
	mustExec(t, db, `INSERT INTO variable_sets (id, name, organization_id, project_id, scope, global) VALUES
		('varset-owned', 'owned', ?, ?, 'project', true), ('varset-org', 'org', ?, NULL, 'organization', true)`, w.org, w.project, w.org)
	mustExec(t, db, `DELETE FROM schema_migration_steps WHERE name = ?`, stepProjectOwnedSets)
	mustExec(t, db, `UPDATE schema_version SET version = ?, in_progress_version = ?`, baseVersion-1, baseVersion-1)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	// A set without an owner is the organization's (fk_variable_sets_project is SET NULL).
	mustExec(t, db, `UPDATE variable_sets SET project_id = NULL WHERE id = 'varset-owned'`)
	other := uuid.New()
	mustExec(t, db, `INSERT INTO projects (id, name, organization_id) VALUES (?, 'other', ?)`, other, w.org)
	sets, err := repository.NewVariableSetRepository(db).ListByProject(other)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, vs := range sets {
		ids = append(ids, vs.ID)
	}
	if !slices.Equal(ids, []string{"varset-org"}) {
		t.Errorf("sets that apply to another project = %v, want only the organization's own global set", ids)
	}
}
