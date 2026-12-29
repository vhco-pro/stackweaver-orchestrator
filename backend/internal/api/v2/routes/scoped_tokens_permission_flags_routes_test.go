// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The permissions attributes of workspaces, runs and task stages tell a caller what the matching
// actions would let it do. For a scoped organization token they must be resolved for the same
// principal the actions judge (the team or project, rbac.Subject) and under the same cap the org
// wall puts on the token's writes, never for the token's owner. Each token here is minted by the
// organization owner, so an answer computed for the owner would advertise every right.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// writeFlags are the workspace flags whose actions are writes.
var writeFlags = []string{
	"can-queue-run", "can-queue-apply", "can-queue-destroy", "can-update-variable", "can-update", "can-destroy",
	"can-lock", "can-unlock", "can-force-unlock",
}

// runFlags are the run flags, all of whose actions are writes.
var runFlags = []string{"can-apply", "can-cancel", "can-discard", "can-force-cancel", "can-force-execute"}

func permissionsOf(t *testing.T, f *scopedTokensFixture, token, path string) map[string]bool {
	t.Helper()
	rec := f.do(t, token, http.MethodGet, path, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d.\nbody: %s", path, rec.Code, rec.Body.String())
	}
	var doc struct {
		Data struct {
			Attributes struct {
				Permissions map[string]bool `json:"permissions"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return doc.Data.Attributes.Permissions
}

func taskStageOverride(t *testing.T, f *scopedTokensFixture, token, runID string) bool {
	t.Helper()
	path := "/api/v2/runs/" + runID + "/task-stages"
	rec := f.do(t, token, http.MethodGet, path, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d.\nbody: %s", path, rec.Code, rec.Body.String())
	}
	var doc struct {
		Data []struct {
			Attributes struct {
				Permissions map[string]bool `json:"permissions"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(doc.Data) != 1 {
		t.Fatalf("GET %s listed %d stages, want 1", path, len(doc.Data))
	}
	return doc.Data[0].Attributes.Permissions["can-override"]
}

// seedPlannedRun seeds a planned run of wsInP with one failed task stage, which apply and override
// both accept.
func seedPlannedRun(t *testing.T, f *scopedTokensFixture) string {
	t.Helper()
	run := models.Run{ID: "run-spf" + uuid.NewString()[:8] + "0000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatalf("seed run: %v", err)
	}
	stage := models.TaskStage{ID: "ts-spf" + uuid.NewString()[:12], RunID: run.ID, Stage: "post_plan", Status: "failed"}
	if err := f.h.db.Create(&stage).Error; err != nil {
		t.Fatalf("seed task stage: %v", err)
	}
	t.Cleanup(func() {
		if err := f.h.db.Where("id = ?", stage.ID).Delete(&models.TaskStage{}).Error; err != nil {
			t.Errorf("delete task stage: %v", err)
		}
		if err := f.h.db.Where("id = ?", run.ID).Delete(&models.Run{}).Error; err != nil {
			t.Errorf("delete run: %v", err)
		}
	})
	return run.ID
}

// assertNoWriteFlags asserts the token is advertised none of the write rights whose actions refuse
// it, and that the actions do refuse it.
func assertNoWriteFlags(t *testing.T, f *scopedTokensFixture, token string) {
	t.Helper()
	// queueRun's effect check counts every run of the workspace, so it runs before one is seeded.
	t.Run("queueing a run is refused", func(t *testing.T) { refused(t, f, token, queueRun(inP)) })
	t.Run("locking is refused", func(t *testing.T) { refused(t, f, token, lockWorkspace(inP)) })
	runID := seedPlannedRun(t, f)

	ws := permissionsOf(t, f, token, "/api/v2/workspaces/"+f.wsInP.ID)
	for _, flag := range writeFlags {
		if got, present := ws[flag]; !present || got {
			t.Errorf("workspace %s = %t (present: %t), want false", flag, got, present)
		}
	}
	if !ws["can-read-settings"] {
		t.Errorf("workspace can-read-settings = false, want true: the token reads the workspace")
	}
	run := permissionsOf(t, f, token, "/api/v2/runs/"+runID)
	for _, flag := range runFlags {
		if run[flag] {
			t.Errorf("run %s = true, want false", flag)
		}
	}
	if taskStageOverride(t, f, token, runID) {
		t.Errorf("task stage can-override = true, want false")
	}

	t.Run("applying is refused", func(t *testing.T) {
		rec := f.do(t, token, http.MethodPost, "/api/v2/runs/"+runID+"/actions/apply", map[string]any{})
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("apply = %d, want 403 or 404.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestScopedTokens_PermissionFlagsFollowTheToken(t *testing.T) {
	fixture := newRunPermissionsFixture(t, "disabled")
	org := fixture.organization(t)
	f := &scopedTokensFixture{
		h:     &goldenHarness{db: fixture.db, router: fixture.router},
		wsInP: org.workspace,
	}
	fixture.seed(t, &models.ConfigurationVersion{WorkspaceID: org.workspace.ID, Status: models.ConfigurationVersionStatusUploaded})
	teamToken := func(t *testing.T, level string) string {
		t.Helper()
		team, _ := fixture.workspaceTeam(t, org, level)
		return fixture.credential(t, runPermissionsCaller{name: level + " team token"}, func() (*models.APIKey, string, error) {
			return fixture.keys.CreateTeamToken(org.owner.ID, team.ID, org.org.ID, nil)
		}).token
	}
	scopedKey := func(t *testing.T, scope string) string {
		t.Helper()
		return fixture.credential(t, runPermissionsCaller{name: scope + " key"}, func() (*models.APIKey, string, error) {
			return fixture.keys.CreateAPIKey(org.owner.ID, "permission-flags", []string{scope}, nil)
		}).token
	}

	t.Run("a read team token minted by an owner", func(t *testing.T) {
		assertNoWriteFlags(t, f, teamToken(t, "read"))
	})
	t.Run("an owner's project read key", func(t *testing.T) {
		assertNoWriteFlags(t, f, scopedKey(t, "project:"+org.workspace.ProjectID.String()+":read"))
	})
	t.Run("an owner's organization read key", func(t *testing.T) {
		assertNoWriteFlags(t, f, scopedKey(t, "org:"+org.org.ID.String()+":read"))
	})

	t.Run("a write team token is advertised what it may do", func(t *testing.T) {
		token := teamToken(t, "write")
		ws := permissionsOf(t, f, token, "/api/v2/workspaces/"+f.wsInP.ID)
		for _, flag := range []string{"can-queue-run", "can-queue-apply", "can-update-variable", "can-lock"} {
			if !ws[flag] {
				t.Errorf("workspace %s = false, want true", flag)
			}
		}
		if ws["can-force-unlock"] {
			t.Errorf("workspace can-force-unlock = true, want false: write access is not workspace admin")
		}
		runID := seedPlannedRun(t, f)
		if run := permissionsOf(t, f, token, "/api/v2/runs/"+runID); !run["can-apply"] {
			t.Errorf("run can-apply = false, want true")
		}
		permitted(t, f, token, lockWorkspace(inP))
	})
	t.Run("an owner's organization write key keeps the owner's rights", func(t *testing.T) {
		token := scopedKey(t, "org:"+org.org.ID.String()+":write")
		ws := permissionsOf(t, f, token, "/api/v2/workspaces/"+f.wsInP.ID)
		for _, flag := range writeFlags {
			if flag == "can-queue-destroy" {
				continue // follows the workspace's allow-destroy-plan
			}
			if !ws[flag] {
				t.Errorf("workspace %s = false, want true", flag)
			}
		}
	})
}
