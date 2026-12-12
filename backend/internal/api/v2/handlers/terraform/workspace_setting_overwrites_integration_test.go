// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The workspace setting-overwrites flag for the execution mode and agent pool must be stored from a
// create or update request and honoured where runs resolve their execution target, so a workspace
// in a project that defaults to an agent pool can opt out with execution-mode "remote", and one that
// does not overwrite inherits the project pool. The response reports the stored flag, so
// tfe_workspace and tfe_workspace_settings read back what they wrote.
//
// The defect these were written against: the handlers never read setting-overwrites, and the
// resolver treated a "remote" workspace as inheriting, so the opt-out still ran on the project pool.
//
// These drive the real handler and real Postgres. Gated behind `integration`; skips unless
// $TEST_DATABASE_URL is set. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceSettingOverwrites'

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

// projectWithAgentPool turns the fixture's project into one that defaults to an agent pool, the
// azure-aws situation the bug was reported against.
func projectWithAgentPool(t *testing.T, f *workspaceBooleansFixture) uuid.UUID {
	t.Helper()
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatalf("load project: %v", err)
	}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "wsow-" + uuid.NewString()[:8], OrganizationScoped: true}
	if err := f.db.Create(pool).Error; err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Update("default_agent_pool_id", nil)
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
	})
	if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Updates(map[string]any{
		"default_execution_mode": "agent", "default_agent_pool_id": pool.ID, "settings_overwritten": true,
	}).Error; err != nil {
		t.Fatalf("set project defaults: %v", err)
	}
	return pool.ID
}

// effective loads the workspace the way a run does and resolves its execution target.
func (f *workspaceBooleansFixture) effective(t *testing.T, id string) settings.Resolved[settings.ExecutionTarget] {
	t.Helper()
	var ws models.Workspace
	if err := f.db.Preload("Project.Organization").First(&ws, "id = ?", id).Error; err != nil {
		t.Fatalf("load workspace %s: %v", id, err)
	}
	return settings.EffectiveExecution(&ws)
}

func overwritesOf(t *testing.T, attrs map[string]any) (executionMode, agentPool bool) {
	t.Helper()
	o, ok := attrs["setting-overwrites"].(map[string]any)
	if !ok {
		t.Fatalf("response has no setting-overwrites object: %v", attrs["setting-overwrites"])
	}
	em, emOK := o["execution-mode"].(bool)
	ap, apOK := o["agent-pool"].(bool)
	if !emOK || !apOK {
		t.Fatalf("setting-overwrites keys must both be booleans: %v", o)
	}
	return em, ap
}

func assertOverwrites(t *testing.T, where string, attrs map[string]any, want bool) {
	t.Helper()
	if em, ap := overwritesOf(t, attrs); em != want || ap != want {
		t.Errorf("%s: setting-overwrites = {execution-mode: %v, agent-pool: %v}, want both %v", where, em, ap, want)
	}
}

func assertRemoteAtWorkspace(t *testing.T, where string, got settings.Resolved[settings.ExecutionTarget]) {
	t.Helper()
	if got.Value.Mode != settings.ExecutionModeRemote || got.Value.PoolID != nil || got.Level != settings.LevelWorkspace {
		t.Errorf("%s: effective = {%q, %v, %q}, want remote with no pool at the workspace", where, got.Value.Mode, got.Value.PoolID, got.Level)
	}
}

func assertProjectPool(t *testing.T, where string, got settings.Resolved[settings.ExecutionTarget], pool uuid.UUID) {
	t.Helper()
	if got.Value.PoolID == nil || *got.Value.PoolID != pool || got.Level != settings.LevelProject {
		t.Errorf("%s: effective = {%q, %v, %q}, want the project pool %s", where, got.Value.Mode, got.Value.PoolID, got.Level, pool)
	}
}

// TestWorkspaceSettingOverwrites_OptOutOfProjectPool is the reported case: tfe_workspace with
// execution_mode = "remote" sends setting-overwrites true for both keys, and the workspace must run
// on hosted capacity, not on its project's agent pool.
func TestWorkspaceSettingOverwrites_OptOutOfProjectPool(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	projectWithAgentPool(t, f)

	id, name, attrs := f.create(t, map[string]any{
		"execution-mode":     "remote",
		"setting-overwrites": map[string]any{"execution-mode": true, "agent-pool": true},
	})
	assertOverwrites(t, "create response", attrs, true)
	if attrs["execution-mode"] != "remote" {
		t.Errorf("create response execution-mode = %v, want remote", attrs["execution-mode"])
	}
	assertRemoteAtWorkspace(t, "after create", f.effective(t, id))

	// Read back on both routes, as the provider's refresh does.
	for _, path := range []string{"/api/v2/workspaces/" + id, "/api/v2/organizations/" + f.orgName + "/workspaces/" + name} {
		code, _, got := f.do(t, http.MethodGet, path, nil)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, code)
		}
		assertOverwrites(t, "GET "+path, got, true)
	}

	// Without a setting-overwrites object an explicit mode still overwrites, as TFE treats it.
	implicitID, _, implicitAttrs := f.create(t, map[string]any{"execution-mode": "remote"})
	assertOverwrites(t, "implicit create response", implicitAttrs, true)
	assertRemoteAtWorkspace(t, "after implicit create", f.effective(t, implicitID))
}

// TestWorkspaceSettingOverwrites_InheritProjectPool: a workspace created without execution settings
// (tfe_workspace sends both keys false) inherits the project pool, and tfe_workspace_settings can
// overwrite and then revert it on either update route.
func TestWorkspaceSettingOverwrites_InheritProjectPool(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	pool := projectWithAgentPool(t, f)

	id, name, attrs := f.create(t, map[string]any{
		"setting-overwrites": map[string]any{"execution-mode": false, "agent-pool": false},
	})
	assertOverwrites(t, "create response", attrs, false)
	assertProjectPool(t, "after create", f.effective(t, id), pool)

	// A workspace created with no execution attributes at all also inherits.
	bareID, _, bareAttrs := f.create(t, nil)
	assertOverwrites(t, "bare create response", bareAttrs, false)
	assertProjectPool(t, "after bare create", f.effective(t, bareID), pool)

	// tfe_workspace_settings with execution_mode = "remote" (UpdateByID).
	code, _, got := f.do(t, http.MethodPatch, "/api/v2/workspaces/"+id, map[string]any{
		"execution-mode":     "remote",
		"agent-pool-id":      "",
		"setting-overwrites": map[string]any{"execution-mode": true, "agent-pool": true},
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH by id = %d (%v)", code, got)
	}
	assertOverwrites(t, "PATCH by id response", got, true)
	assertRemoteAtWorkspace(t, "after overwrite", f.effective(t, id))

	// An unrelated update leaves the flag alone.
	code, _, got = f.do(t, http.MethodPatch, "/api/v2/workspaces/"+id, map[string]any{"description": "core"})
	if code != http.StatusOK {
		t.Fatalf("unrelated PATCH = %d (%v)", code, got)
	}
	assertOverwrites(t, "unrelated PATCH response", got, true)

	// tfe_workspace_settings with execution_mode removed sends both keys false (Update by name).
	code, _, got = f.do(t, http.MethodPatch, "/api/v2/organizations/"+f.orgName+"/workspaces/"+name, map[string]any{
		"setting-overwrites": map[string]any{"execution-mode": false, "agent-pool": false},
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH by name = %d (%v)", code, got)
	}
	assertOverwrites(t, "PATCH by name response", got, false)
	assertProjectPool(t, "after revert", f.effective(t, id), pool)
}

// TestWorkspaceSettingOverwrites_UpdateByIDRemoteClearsPool: tfe_workspace switching execution_mode
// from "agent" to "remote" sends execution-mode remote with only the execution-mode overwrite and no
// pool to UpdateByID. The stored pool must be cleared, as the by-name route does, so neither the
// response's agent-pool relationship nor run authorization sees the old pool.
func TestWorkspaceSettingOverwrites_UpdateByIDRemoteClearsPool(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	pool := projectWithAgentPool(t, f)

	id, _, _ := f.create(t, map[string]any{"execution-mode": "remote"})
	// Put the workspace on the pool directly: the fixture has no pool repository to validate one.
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
		"execution_mode": "agent", "agent_pool_id": pool, "execution_overwritten": true,
	}).Error; err != nil {
		t.Fatalf("put workspace on the pool: %v", err)
	}

	code, _, got := f.do(t, http.MethodPatch, "/api/v2/workspaces/"+id, map[string]any{
		"execution-mode":     "remote",
		"setting-overwrites": map[string]any{"execution-mode": true},
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH by id = %d (%v)", code, got)
	}
	assertOverwrites(t, "PATCH by id response", got, true)

	var stored models.Workspace
	if err := f.db.First(&stored, "id = ?", id).Error; err != nil {
		t.Fatalf("load workspace: %v", err)
	}
	if stored.ExecutionMode != "remote" || stored.AgentPoolID != nil {
		t.Errorf("stored = {%q, %v}, want {remote, nil}", stored.ExecutionMode, stored.AgentPoolID)
	}
	assertRemoteAtWorkspace(t, "after switch to remote", f.effective(t, id))
}

// TestWorkspaceSettingOverwrites_InheritOnlyResetsStoredAssignment: a request that sends only
// setting-overwrites false must store the reset mode and pool on both update routes, not only the
// flag. An update that sends neither execution-mode nor agent-pool-id otherwise keeps the stored
// assignment columns (#1261, D2), which left an inheriting row still naming its old pool.
func TestWorkspaceSettingOverwrites_InheritOnlyResetsStoredAssignment(t *testing.T) {
	f := setupWorkspaceBooleans(t)
	pool := projectWithAgentPool(t, f)

	id, name, _ := f.create(t, map[string]any{"execution-mode": "remote"})
	for _, path := range []string{"/api/v2/workspaces/" + id, "/api/v2/organizations/" + f.orgName + "/workspaces/" + name} {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", id).Updates(map[string]any{
			"execution_mode": "agent", "agent_pool_id": pool, "execution_overwritten": true,
		}).Error; err != nil {
			t.Fatalf("put workspace on the pool: %v", err)
		}

		code, _, got := f.do(t, http.MethodPatch, path, map[string]any{
			"setting-overwrites": map[string]any{"execution-mode": false, "agent-pool": false},
		})
		if code != http.StatusOK {
			t.Fatalf("PATCH %s = %d (%v)", path, code, got)
		}
		assertOverwrites(t, "PATCH "+path+" response", got, false)

		var stored models.Workspace
		if err := f.db.First(&stored, "id = ?", id).Error; err != nil {
			t.Fatalf("load workspace: %v", err)
		}
		if stored.ExecutionMode != "remote" || stored.AgentPoolID != nil || stored.ExecutionSettingsOverwritten() {
			t.Errorf("PATCH %s stored = {%q, %v, overwritten %v}, want {remote, nil, false}", path, stored.ExecutionMode, stored.AgentPoolID, stored.ExecutionSettingsOverwritten())
		}
		assertProjectPool(t, "after inherit via "+path, f.effective(t, id), pool)
	}
}
