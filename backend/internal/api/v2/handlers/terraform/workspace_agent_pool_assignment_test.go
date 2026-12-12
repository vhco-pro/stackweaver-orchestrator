// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// One assignment rule on both workspace update routes, and the pool check held until the write
// commits (#1261, AC-02 and AC-06).
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestWorkspacePoolAssignment'

//go:build integration

package terraform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

func (f *workspacePoolFixture) modeOf(t *testing.T, workspaceID string) string {
	t.Helper()
	var w models.Workspace
	if err := f.db.Select("execution_mode").First(&w, "id = ?", workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	return w.ExecutionMode
}

func (f *workspacePoolFixture) agentWorkspace(t *testing.T) (id, name string) {
	t.Helper()
	id, name, _ = f.create(t, nil)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{"execution_mode": "agent", "agent_pool_id": f.own.ID}).Error; err != nil {
		t.Fatal(err)
	}
	return id, name
}

func (f *workspacePoolFixture) update(t *testing.T, route, id, name string, attrs map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	if route == "by name" {
		return f.send(t, http.MethodPatch, "/api/v2/organizations/"+f.orgName+"/workspaces/"+name, attrs)
	}
	return f.send(t, http.MethodPatch, "/api/v2/workspaces/"+id, attrs)
}

func TestWorkspacePoolAssignment_OneRuleOnBothRoutes(t *testing.T) {
	f := setupWorkspacePools(t)
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name := f.agentWorkspace(t)
			if rec := f.update(t, route, id, name, map[string]any{"execution-mode": "remote"}); rec.Code != http.StatusOK {
				t.Fatalf("mode remote: %d %s", rec.Code, rec.Body.String())
			}
			if got := f.poolOf(t, id); got != "" {
				t.Errorf("mode remote kept pool %q", got)
			}

			id, name = f.agentWorkspace(t)
			if rec := f.update(t, route, id, name, map[string]any{"agent-pool-id": ""}); rec.Code != http.StatusOK {
				t.Fatalf("clearing the pool: %d %s", rec.Code, rec.Body.String())
			}
			if got := f.modeOf(t, id); got != "remote" {
				t.Errorf("clearing an agent workspace's pool left mode %q, want remote", got)
			}

			// A stored pool that becomes active again is checked: here the workspace was excluded
			// from it while the workspace ran remotely.
			id, name = f.agentWorkspace(t)
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Update("execution_mode", "remote").Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", f.own.ID, id).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Exec("DELETE FROM agent_pool_excluded_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", f.own.ID, id)
			})
			rec := f.update(t, route, id, name, map[string]any{"execution-mode": "agent"})
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "Invalid Agent Pool") {
				t.Errorf("reactivating an excluded stored pool: %d %s, want 422 Invalid Agent Pool", rec.Code, rec.Body.String())
			}
			if got := f.modeOf(t, id); got != "remote" {
				t.Errorf("the refused update changed the mode to %q", got)
			}
		})
	}
}

// An update that sends neither field never writes back the assignment it loaded: a reassignment that
// commits while the update waits for the row survives (#1261, AC-06).
func TestWorkspacePoolAssignment_UnrelatedUpdateKeepsAConcurrentReassignment(t *testing.T) {
	f := setupWorkspacePools(t)
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name := f.agentWorkspace(t)
			reassign := f.db.Begin()
			t.Cleanup(func() { reassign.Rollback() })
			if err := reassign.Model(&models.Workspace{}).Where("id = ?", id).Update("agent_pool_id", f.own2.ID).Error; err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.update(t, route, id, name, map[string]any{"description": "edited"}) }()
			awaitWorkspaceLockWait(t, f.db)
			if err := reassign.Commit().Error; err != nil {
				t.Fatal(err)
			}
			if rec := <-done; rec.Code != http.StatusOK {
				t.Fatalf("description-only update: %d %s", rec.Code, rec.Body.String())
			}
			if got := f.poolOf(t, id); got != f.own2.ID.String() {
				t.Errorf("the unrelated update wrote back pool %q, want the reassigned %q", got, f.own2.ID)
			}
		})
	}
}

// effectiveOf resolves the workspace's execution target as its runs do.
func (f *workspacePoolFixture) effectiveOf(t *testing.T, workspaceID string) settings.ExecutionTarget {
	t.Helper()
	var w models.Workspace
	if err := f.db.Preload("Project.Organization").First(&w, "id = ?", workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	return settings.EffectiveExecution(&w).Value
}

// The setting-overwrites flag is part of the assignment: an update that decides none of mode, pool
// and setting-overwrites never writes back the flag it loaded, so a concurrent inherit or overwrite
// change keeps the effective target it set (#1261, AC-06, R-5 F-02).
func TestWorkspacePoolAssignment_UnrelatedUpdateKeepsAConcurrentInheritanceChange(t *testing.T) {
	f := setupWorkspacePools(t)
	cases := []struct {
		name           string
		projectDefault bool // the project defaults to agent mode on f.own, so inheriting differs from remote
		start          map[string]any
		change         map[string]any
		want           settings.ExecutionTarget
	}{
		{
			name:           "inherit",
			projectDefault: true,
			start:          map[string]any{"execution_mode": "agent", "agent_pool_id": f.own2.ID, "execution_overwritten": true},
			change:         map[string]any{"execution_mode": "remote", "agent_pool_id": nil, "execution_overwritten": false},
			want:           settings.ExecutionTarget{Mode: settings.ExecutionModeAgent, PoolID: &f.own.ID},
		},
		{
			name:   "overwrite",
			start:  map[string]any{"execution_mode": "remote", "agent_pool_id": nil, "execution_overwritten": false},
			change: map[string]any{"execution_mode": "agent", "agent_pool_id": f.own2.ID, "execution_overwritten": true},
			want:   settings.ExecutionTarget{Mode: settings.ExecutionModeAgent, PoolID: &f.own2.ID},
		},
	}
	for _, route := range []string{"by name", "by id"} {
		for _, tc := range cases {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				if tc.projectDefault {
					if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Updates(map[string]any{"default_execution_mode": "agent", "default_agent_pool_id": f.own.ID}).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Updates(map[string]any{"default_execution_mode": "remote", "default_agent_pool_id": nil})
					})
				}
				id, name, _ := f.create(t, nil)
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(tc.start).Error; err != nil {
					t.Fatal(err)
				}
				change := f.db.Begin()
				t.Cleanup(func() { change.Rollback() })
				if err := change.Model(&models.Workspace{}).Where("id = ?", id).Updates(tc.change).Error; err != nil {
					t.Fatal(err)
				}
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- f.update(t, route, id, name, map[string]any{"description": "edited"}) }()
				awaitWorkspaceLockWait(t, f.db)
				if err := change.Commit().Error; err != nil {
					t.Fatal(err)
				}
				if rec := <-done; rec.Code != http.StatusOK {
					t.Fatalf("description-only update: %d %s", rec.Code, rec.Body.String())
				}
				got := f.effectiveOf(t, id)
				if got.Mode != tc.want.Mode || (got.PoolID == nil) != (tc.want.PoolID == nil) || (got.PoolID != nil && *got.PoolID != *tc.want.PoolID) {
					t.Errorf("effective target after the unrelated update = %+v, want %+v", got, tc.want)
				}
			})
		}
	}
}

// A pool assignment that waits on a revocation of its pool is refused once the revocation commits,
// and its write does not happen (#1261, AC-02).
func TestWorkspacePoolAssignment_CheckWaitsForARevocation(t *testing.T) {
	f := setupWorkspacePools(t)
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name, _ := f.create(t, nil)
			revoke := f.db.Begin()
			t.Cleanup(func() { revoke.Rollback() })
			if err := revoke.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.own2.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := revoke.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", f.own2.ID, id).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Exec("DELETE FROM agent_pool_excluded_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", f.own2.ID, id)
			})
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.update(t, route, id, name, agentPoolAttrs(f.own2.ID.String())) }()
			awaitPoolLockWait(t, f.db)
			if err := revoke.Commit().Error; err != nil {
				t.Fatal(err)
			}
			if rec := <-done; rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("assignment after the revocation: %d %s, want 422", rec.Code, rec.Body.String())
			}
			if got := f.poolOf(t, id); got != "" {
				t.Errorf("the refused assignment was written: pool %q", got)
			}
		})
	}
}

// An assignment that holds the pool lock first commits its write, and the revocation waits for it
// (#1261, AC-02, R-4 F-04).
func TestWorkspacePoolAssignment_CheckFirstCommitsBeforeTheRevocation(t *testing.T) {
	f := setupWorkspacePools(t)
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name, _ := f.create(t, nil)
			// Hold the workspace row, so the assignment takes the pool lock and then waits to write.
			rowHold := f.db.Begin()
			t.Cleanup(func() { rowHold.Rollback() })
			if err := rowHold.Exec("SELECT id FROM workspaces WHERE id = ? FOR UPDATE", id).Error; err != nil {
				t.Fatal(err)
			}
			assigned := make(chan *httptest.ResponseRecorder, 1)
			go func() { assigned <- f.update(t, route, id, name, agentPoolAttrs(f.own2.ID.String())) }()
			awaitWorkspaceLockWait(t, f.db)
			revoked := make(chan error, 1)
			go func() {
				revoked <- f.db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.own2.ID).Error; err != nil {
						return err
					}
					return tx.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", f.own2.ID, id).Error
				})
			}()
			t.Cleanup(func() {
				f.db.Exec("DELETE FROM agent_pool_excluded_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", f.own2.ID, id)
			})
			awaitPoolLockWait(t, f.db)
			if err := rowHold.Rollback().Error; err != nil {
				t.Fatal(err)
			}
			if rec := <-assigned; rec.Code != http.StatusOK {
				t.Fatalf("assignment that held the pool lock first: %d %s, want 200", rec.Code, rec.Body.String())
			}
			if err := <-revoked; err != nil {
				t.Fatalf("revocation after the assignment: %v", err)
			}
			if got := f.poolOf(t, id); got != f.own2.ID.String() {
				t.Errorf("the assignment that checked first was not stored: pool %q", got)
			}
		})
	}
}

func awaitWorkspaceLockWait(t *testing.T, db *gorm.DB) { t.Helper(); awaitLockOn(t, db, "workspaces") }

func awaitPoolLockWait(t *testing.T, db *gorm.DB) { t.Helper(); awaitLockOn(t, db, "agent_pools") }

func awaitLockOn(t *testing.T, db *gorm.DB, table string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var n int64
		if err := db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND position(? in query) > 0`, table).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no request waited on a lock of %s", table)
}

// A pool ID sent with a mode other than agent is refused on both routes and nothing is stored, so a
// foreign or hosted pool cannot be parked on a remote workspace and activated later (#1261, R-4 F-02).
func TestWorkspacePoolAssignment_PoolWithoutAgentModeIsRefused(t *testing.T) {
	f := setupWorkspacePools(t)
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name, _ := f.create(t, nil)
			for _, pool := range []string{f.other.ID.String(), f.own.ID.String()} {
				rec := f.update(t, route, id, name, map[string]any{"execution-mode": "remote", "agent-pool-id": pool})
				if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "agent-pool-id needs execution-mode agent") {
					t.Errorf("mode remote with pool %s: %d %s, want 422", pool, rec.Code, rec.Body.String())
				}
				if got := f.poolOf(t, id); got != "" {
					t.Errorf("the refused request stored pool %q", got)
				}
			}
		})
	}
}

// pauseWorkspaceInsert makes an insert of a workspace named name wait, inside its own transaction,
// on an advisory lock the returned release frees: the create has passed its pool check and holds the
// pool lock while it waits. The trigger is dropped when the test ends.
func pauseWorkspaceInsert(t *testing.T, db *gorm.DB, name string) (release func()) {
	t.Helper()
	sfx := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	key := int64(uuid.New().ID())
	fn, trg := "sw_test_pause_ws_"+sfx, "sw_test_pause_ws_"+sfx
	if err := db.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(` + fmt.Sprint(key) + `); RETURN NEW; END $$`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TRIGGER ` + trg + ` BEFORE INSERT ON workspaces FOR EACH ROW WHEN (NEW.name = '` + name + `') EXECUTE FUNCTION ` + fn + `()`).Error; err != nil {
		db.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec(`DROP TRIGGER IF EXISTS ` + trg + ` ON workspaces`)
		db.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	})
	hold := db.Begin()
	t.Cleanup(func() { hold.Rollback() })
	if err := hold.Exec("SELECT pg_advisory_xact_lock(?)", key).Error; err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := hold.Commit().Error; err != nil {
			t.Fatal(err)
		}
	}
}

// narrowOwn2 locks f.own2 FOR UPDATE and stops it serving the organization, in a transaction it
// returns uncommitted, as a pool edit revoking it holds it.
func (f *workspacePoolFixture) narrowOwn2(t *testing.T) *gorm.DB {
	t.Helper()
	revoke := f.db.Begin()
	t.Cleanup(func() { revoke.Rollback() })
	if err := revoke.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.own2.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := revoke.Exec("UPDATE agent_pools SET organization_scoped = false WHERE id = ?", f.own2.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Exec("UPDATE agent_pools SET organization_scoped = true WHERE id = ?", f.own2.ID) })
	return revoke
}

// A workspace create races a revocation of its pool in both orders: after the revocation it is
// refused and nothing is created; holding the pool lock first, it commits and the revocation waits
// (#1261, AC-02, R-5 F-06).
func TestWorkspacePoolAssignment_CreateRacesARevocation(t *testing.T) {
	f := setupWorkspacePools(t)
	createAttrs := func(name string) map[string]any {
		attrs := agentPoolAttrs(f.own2.ID.String())
		attrs["name"], attrs["project-id"] = name, f.projectID.String()
		return attrs
	}
	count := func(t *testing.T, name string) int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", f.projectID, name).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	post := func(name string) <-chan *httptest.ResponseRecorder {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			done <- f.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", createAttrs(name))
		}()
		return done
	}

	t.Run("revocation first", func(t *testing.T) {
		name := "wsrace-" + uuid.NewString()[:8]
		revoke := f.narrowOwn2(t)
		done := post(name)
		awaitPoolLockWait(t, f.db)
		if err := revoke.Commit().Error; err != nil {
			t.Fatal(err)
		}
		if rec := <-done; rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("create after the revocation: %d %s, want 422", rec.Code, rec.Body.String())
		}
		if n := count(t, name); n != 0 {
			t.Errorf("the refused create stored %d workspaces", n)
		}
	})

	t.Run("check first", func(t *testing.T) {
		name := "wsrace-" + uuid.NewString()[:8]
		release := pauseWorkspaceInsert(t, f.db, name)
		done := post(name)
		awaitLockOn(t, f.db, "workspaces")
		revoked := make(chan error, 1)
		go func() {
			revoked <- f.db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec("SELECT id FROM agent_pools WHERE id = ? FOR UPDATE", f.own2.ID).Error; err != nil {
					return err
				}
				return tx.Exec("UPDATE agent_pools SET organization_scoped = false WHERE id = ?", f.own2.ID).Error
			})
		}()
		t.Cleanup(func() { f.db.Exec("UPDATE agent_pools SET organization_scoped = true WHERE id = ?", f.own2.ID) })
		awaitPoolLockWait(t, f.db)
		release()
		if rec := <-done; rec.Code != http.StatusCreated {
			t.Fatalf("create that held the pool lock first: %d %s, want 201", rec.Code, rec.Body.String())
		}
		if err := <-revoked; err != nil {
			t.Fatalf("the revocation after the create: %v", err)
		}
		if n := count(t, name); n != 1 {
			t.Errorf("the create that checked first stored %d workspaces, want 1", n)
		}
	})
}

// A pool ID that is not a valid ID, sent with agent mode, is answered like a pool that does not exist
// on create and both updates, and changes nothing (#1261, AC-02, R-6 F-02).
func TestWorkspacePoolAssignment_MalformedPoolIDIsNotFound(t *testing.T) {
	f := setupWorkspacePools(t)
	malformed := agentPoolAttrs("not-a-pool-id")

	name := "wsbad-" + uuid.NewString()[:8]
	attrs := agentPoolAttrs("not-a-pool-id")
	attrs["name"], attrs["project-id"] = name, f.projectID.String()
	rec := f.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", attrs)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "Agent pool not found") {
		t.Errorf("create with a malformed pool ID: %d %s, want 422 Agent pool not found", rec.Code, rec.Body.String())
	}
	var created int64
	f.db.Model(&models.Workspace{}).Where("project_id = ? AND name = ?", f.projectID, name).Count(&created)
	if created != 0 {
		t.Errorf("the refused create stored %d workspace(s)", created)
	}

	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name := f.agentWorkspace(t)
			rec := f.update(t, route, id, name, malformed)
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "Agent pool not found") {
				t.Errorf("update with a malformed pool ID: %d %s, want 422 Agent pool not found", rec.Code, rec.Body.String())
			}
			if got := f.poolOf(t, id); got != f.own.ID.String() {
				t.Errorf("the refused update left pool %q, want the stored %q", got, f.own.ID)
			}
		})
	}
}

// The organization's hosted pool cannot be selected as a workspace's agent pool on create or either
// update: each answers "Agent pool not found" like a pool that does not exist and stores nothing
// (#1261, AC-02, R-6).
func TestWorkspacePoolAssignment_HostedPoolIsNotFound(t *testing.T) {
	f := setupWorkspacePools(t)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	hosted := &models.AgentPool{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "hosted-" + uuid.NewString()[:8], Kind: models.AgentPoolKindHosted, OrganizationScoped: true}
	if err := f.db.Create(hosted).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.Workspace{}).Where("agent_pool_id = ?", hosted.ID).Update("agent_pool_id", nil)
		f.db.Delete(&models.AgentPool{}, "id = ?", hosted.ID)
	})
	missing := f.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", func() map[string]any {
		a := agentPoolAttrs(uuid.NewString())
		a["name"], a["project-id"] = "wsmiss-"+uuid.NewString()[:8], f.projectID.String()
		return a
	}())

	name := "wshosted-" + uuid.NewString()[:8]
	attrs := agentPoolAttrs(hosted.ID.String())
	attrs["name"], attrs["project-id"] = name, f.projectID.String()
	rec := f.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/workspaces", attrs)
	if rec.Code != missing.Code || rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "Agent pool not found") {
		t.Errorf("create with the hosted pool: %d %s, want the missing-pool answer %d %s", rec.Code, rec.Body.String(), missing.Code, missing.Body.String())
	}
	for _, route := range []string{"by name", "by id"} {
		t.Run(route, func(t *testing.T) {
			id, name := f.agentWorkspace(t)
			rec := f.update(t, route, id, name, agentPoolAttrs(hosted.ID.String()))
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "Agent pool not found") {
				t.Errorf("update with the hosted pool: %d %s, want 422 Agent pool not found", rec.Code, rec.Body.String())
			}
			if got := f.poolOf(t, id); got != f.own.ID.String() {
				t.Errorf("the refused update left pool %q, want the stored %q", got, f.own.ID)
			}
		})
	}
	var naming int64
	f.db.Model(&models.Workspace{}).Where("agent_pool_id = ?", hosted.ID).Count(&naming)
	if naming != 0 {
		t.Errorf("%d workspace(s) name the hosted pool", naming)
	}
}
