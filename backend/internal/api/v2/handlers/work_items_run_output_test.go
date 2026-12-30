// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// While protected plan delivery is on, the error and output of a run's work item are for callers
// with full state access to its workspace. The list and the single read agree, and a work item
// that belongs to no run keeps both.
func TestWorkItems_RunOutputNeedsFullState(t *testing.T) {
	const text, output = "raw sync error", "raw sync output"
	f := setupPlatformAdminFixture(t)
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "output-" + f.sfx}
	workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: "ws-" + f.sfx}
	run := &models.Run{ID: "run-" + uuid.NewString()[:16], WorkspaceID: workspace.ID, Status: models.RunStatusErrored, Operation: models.RunOperationPlanAndApply}
	readers := f.team(t, f.orgA, "output-"+f.sfx, f.member)
	custom, outputs, runs := "custom", "read-outputs", "read"
	access := &models.TeamWorkspaceAccess{TeamID: readers.ID, WorkspaceID: workspace.ID, Access: &custom, StateVersions: &outputs, Runs: &runs}
	module := uuid.New()
	ofRun := &models.WorkItem{Kind: models.WorkItemConfigurationSnapshot, RunID: &run.ID}
	ofModule := &models.WorkItem{Kind: models.WorkItemModuleTagSnapshot, ModuleID: &module, RequestedRef: "v1"}
	for _, item := range []*models.WorkItem{ofRun, ofModule} {
		item.OrganizationID, item.TriggeredBy, item.ErrorMessage, item.Output = f.orgA.ID, "manual", text, output
	}
	for _, row := range []any{project, workspace, run, access, ofRun, ofModule} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id IN ?", []string{ofRun.ID, ofModule.ID}).Delete(&models.WorkItem{})
		f.db.Where("workspace_id = ?", workspace.ID).Delete(&models.TeamWorkspaceAccess{})
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
		f.db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})

	h := NewWorkItemHandler(repository.NewOrganizationRepository(f.db), repository.NewWorkItemRepository(f.db), f.authSvc, newProviderRBAC(f.db))
	r := platformAdminRouter()
	r.GET("/api/v2/organizations/:name/work-items", h.List)
	r.GET("/api/v2/work-items/:id", h.Get)
	type resource struct {
		ID         string             `json:"id"`
		Attributes WorkItemAttributes `json:"attributes"`
	}
	get := func(path string, as *models.User, into any, wantCache string) {
		t.Helper()
		rec := platformAdminCall(t, r, http.MethodGet, path, browserAs(as), "")
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != wantCache {
			t.Errorf("GET %s Cache-Control = %q, want %q", path, got, wantCache)
		}
	}
	check := func(name string, as *models.User, runText, runOutput, runCache string) {
		t.Helper()
		var list struct {
			Data []resource `json:"data"`
		}
		get("/api/v2/organizations/"+f.orgA.Name+"/work-items?page%5Bsize%5D=100", as, &list, runCache)
		listed := map[string]string{}
		for _, item := range list.Data {
			listed[item.ID] = item.Attributes.ErrorMessage
		}
		for id, want := range map[string][2]string{ofRun.ID: {runText, runOutput}, ofModule.ID: {text, output}} {
			if got, ok := listed[id]; !ok || got != want[0] {
				t.Errorf("%s: %s listed = %v with error %q, want %q", name, id, ok, got, want[0])
			}
			var one struct {
				Data resource `json:"data"`
			}
			wantCache := ""
			if id == ofRun.ID {
				wantCache = runCache
			}
			get("/api/v2/work-items/"+id, as, &one, wantCache)
			if a := one.Data.Attributes; a.ErrorMessage != want[0] || a.Output != want[1] {
				t.Errorf("%s: %s reads error %q and output %q, want %q", name, id, a.ErrorMessage, a.Output, want)
			}
		}
	}

	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	const privateCache = "private, no-store"
	check("run read without full state access", f.member, "Execution failed. Private diagnostics are available to authorized readers.", "", privateCache)
	check("an owner", f.owner, text, output, privateCache)
	if err := f.db.Model(access).UpdateColumn("state_versions", "read").Error; err != nil {
		t.Fatal(err)
	}
	check("full state access", f.member, text, output, privateCache)
	if err := f.db.Model(access).UpdateColumn("state_versions", "read-outputs").Error; err != nil {
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "false")
	check("protected delivery off", f.member, text, output, "")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	if err := f.db.Delete(workspace).Error; err != nil {
		t.Fatal(err)
	}
	check("an owner after the workspace was deleted", f.owner, text, output, privateCache)
}
