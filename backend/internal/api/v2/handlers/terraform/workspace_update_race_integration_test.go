// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A PATCH of a workspace writes only what it changes, so it never reverts an edit that commits while
// it is in flight (E-03 in docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/terraform/ -run 'TestWorkspaceUpdateRace'

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceUpdateRace(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).
		Updates(map[string]any{"auto_apply": true, "allow_destroy_plan": true}).Error; err != nil {
		t.Fatal(err)
	}
	holder := dbtest.HoldRow(t, f.db, "workspaces", f.workspaceID, "auto_apply = false, allow_destroy_plan = false, vcs_branch = 'release'")
	var code int
	holder.CommitBehind(t, f.db, func() {
		code = wsAuthzReq(t, f, http.MethodPatch, "/workspaces/"+f.workspaceID,
			`{"data":{"type":"workspaces","attributes":{"description":"edited"}}}`, f.owner.ID)
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d", code)
	}
	var ws models.Workspace
	if err := f.db.First(&ws, "id = ?", f.workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	if ws.AutoApply || ws.AllowDestroyPlan || ws.VCSBranch != "release" || ws.Description != "edited" {
		t.Errorf("auto_apply %v allow_destroy_plan %v branch %q description %q, want false, false, release, edited", ws.AutoApply, ws.AllowDestroyPlan, ws.VCSBranch, ws.Description)
	}
}

// A PATCH that moves the workspace to another repository while another edit changes its branch is
// refused with a code a client can act on, and repeating it succeeds.
func TestWorkspaceUpdateRace_ASourceEditIsNotMerged(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).
		Updates(map[string]any{"vcs_repository": "acme/repo-a", "vcs_branch": "main"}).Error; err != nil {
		t.Fatal(err)
	}
	patch := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/workspaces/"+f.workspaceID,
			strings.NewReader(`{"data":{"type":"workspaces","attributes":{"vcs-repository":"acme/repo-b","vcs-branch":"main"}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-User", f.owner.ID.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	holder := dbtest.HoldRow(t, f.db, "workspaces", f.workspaceID, "vcs_branch = 'release'")
	var rec *httptest.ResponseRecorder
	holder.CommitBehind(t, f.db, func() { rec = patch() })
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"edit_conflict"`) {
		t.Fatalf("PATCH = %d (%s), want 409 edit_conflict", rec.Code, rec.Body)
	}
	stored := func() (repository, branch string) {
		t.Helper()
		var ws models.Workspace
		if err := f.db.First(&ws, "id = ?", f.workspaceID).Error; err != nil {
			t.Fatal(err)
		}
		return ws.VCSRepository, ws.VCSBranch
	}
	if repository, branch := stored(); repository != "acme/repo-a" || branch != "release" {
		t.Errorf("after the refusal the workspace follows %s at %s, want the other edit's acme/repo-a at release", repository, branch)
	}
	if rec = patch(); rec.Code != http.StatusOK {
		t.Fatalf("the repeated PATCH = %d (%s)", rec.Code, rec.Body)
	}
	if repository, branch := stored(); repository != "acme/repo-b" || branch != "main" {
		t.Errorf("the workspace follows %s at %s, want acme/repo-b at main", repository, branch)
	}
}

func TestWorkspaceUpdateRace_ExplicitAutoQueueConflicts(t *testing.T) {
	for _, byID := range []bool{false, true} {
		name := "by name"
		if byID {
			name = "by ID"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkspaceByIDAuthzFixture(t)
			f.router.PATCH("/organizations/:name/workspaces/:workspace_name", f.h.Update)
			path := "/organizations/" + f.org.Name + "/workspaces/wsA"
			if byID {
				path = "/workspaces/" + f.workspaceID
			}
			holder := dbtest.HoldRow(t, f.db, "workspaces", f.workspaceID, "auto_queue_runs = true")
			var rec *httptest.ResponseRecorder
			holder.CommitBehind(t, f.db, func() {
				rec = workspaceRacePatch(t, f, path, `{"vcs-repository":"acme/repo","auto-queue-runs":false}`)
			})
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"edit_conflict"`) {
				t.Fatalf("PATCH = %d (%s), want 409 edit_conflict", rec.Code, rec.Body)
			}
			var ws models.Workspace
			if err := f.db.Take(&ws, "id = ?", f.workspaceID).Error; err != nil {
				t.Fatal(err)
			}
			if !ws.AutoQueueRuns || ws.VCSRepository != "" {
				t.Errorf("after the refusal auto-queue-runs = %t and vcs-repository = %q", ws.AutoQueueRuns, ws.VCSRepository)
			}
		})
	}
}

func TestWorkspaceUpdateRace_ExplicitAutoApplyConflicts(t *testing.T) {
	for _, name := range []string{"by name", "by ID"} {
		t.Run(name, func(t *testing.T) {
			f := setupWorkspaceByIDAuthzFixture(t)
			f.router.PATCH("/organizations/:name/workspaces/:workspace_name", f.h.Update)
			path := "/organizations/" + f.org.Name + "/workspaces/wsA"
			if name == "by ID" {
				path = "/workspaces/" + f.workspaceID
			}
			holder := dbtest.HoldRow(t, f.db, "workspaces", f.workspaceID, "auto_apply = true")
			var rec *httptest.ResponseRecorder
			holder.CommitBehind(t, f.db, func() {
				rec = workspaceRacePatch(t, f, path, `{"description":"edited","auto-apply":false}`)
			})
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"edit_conflict"`) {
				t.Fatalf("PATCH = %d (%s), want 409 edit_conflict", rec.Code, rec.Body)
			}
			var ws models.Workspace
			if err := f.db.Take(&ws, "id = ?", f.workspaceID).Error; err != nil {
				t.Fatal(err)
			}
			if !ws.AutoApply || ws.Description == "edited" {
				t.Errorf("after the refusal auto-apply = %t and description = %q", ws.AutoApply, ws.Description)
			}
		})
	}
}

func TestWorkspaceUpdateRace_PoolNameMatchesReadback(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	poolA := models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "pool-a"}
	poolB := models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "pool-b"}
	for _, pool := range []*models.AgentPool{&poolA, &poolB} {
		if err := f.db.Create(pool).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("agent_pool_id", nil)
		f.db.Delete(&poolB)
		f.db.Delete(&poolA)
	})
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("agent_pool_id", poolA.ID).Error; err != nil {
		t.Fatal(err)
	}
	holder := dbtest.HoldRow(t, f.db, "workspaces", f.workspaceID, "agent_pool_id = ?", poolB.ID)
	var rec *httptest.ResponseRecorder
	holder.CommitBehind(t, f.db, func() {
		rec = workspaceRacePatch(t, f, "/workspaces/"+f.workspaceID, `{"description":"edited"}`)
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", rec.Code, rec.Body)
	}
	var doc struct {
		Data struct {
			Attributes struct {
				PoolID   string `json:"agent-pool-id"`
				PoolName string `json:"agent-pool-name"`
			}
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := doc.Data.Attributes
	if got.PoolID != poolB.ID.String() || (got.PoolName != "" && got.PoolName != poolB.Name) {
		t.Errorf("response pool = %s (%q), want %s (%q or omitted)", got.PoolID, got.PoolName, poolB.ID, poolB.Name)
	}
}

func workspaceRacePatch(t *testing.T, f *wsAuthzFixture, path, attrs string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path,
		strings.NewReader(`{"data":{"type":"workspaces","attributes":`+attrs+`}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}
