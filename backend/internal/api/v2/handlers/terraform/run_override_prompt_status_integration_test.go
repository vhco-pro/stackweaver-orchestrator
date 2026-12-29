// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// While the Terraform and OpenTofu CLIs ask for an override they read the run every three seconds,
// and give the prompt up unless its status is policy_override or post_plan_awaiting_decision
// (confirm in internal/cloud/backend_common.go). terraform-provider-tfe fails on the second and does
// not continue from the first, so only a read by the CLI's cloud integration reports it.
func TestRunRead_KeepsTheOverridePromptOpen(t *testing.T) {
	f := setupRunAuthzFixture(t)
	stage := awaitOverride(t, f, models.RunStatusPostPlanRunning)
	setStage := func(status string) {
		t.Helper()
		if err := f.db.Model(stage).Update("status", status).Error; err != nil {
			t.Fatal(err)
		}
	}
	setRun := func(status models.RunStatus) {
		t.Helper()
		if err := f.db.Model(&models.Run{ID: f.runID}).Update("status", status).Error; err != nil {
			t.Fatal(err)
		}
	}
	read := func(path, integration string) map[string]any {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", f.owner.ID.String())
		if integration != "" {
			req.Header.Set("X-Terraform-Integration", integration)
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
		}
		var doc struct{ Data any }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if list, ok := doc.Data.([]any); ok {
			doc.Data = list[0]
		}
		return doc.Data.(map[string]any)["attributes"].(map[string]any)
	}
	one, list := "/runs/"+f.runID, "/workspaces/"+f.workspaceID+"/runs"

	for _, tc := range []struct {
		name, path, integration, want string
	}{
		{"the CLI", one, "cloud", "post_plan_awaiting_decision"},
		{"the CLI with its stages", one + "?include=task_stages", "cloud", "post_plan_awaiting_decision"},
		{"the provider and every other caller", one, "", "post_plan_running"},
		{"another integration", one, "other", "post_plan_running"},
		{"a list", list, "cloud", "post_plan_running"},
	} {
		if got := read(tc.path, tc.integration)["status"]; got != tc.want {
			t.Errorf("%s reads %v, want %s", tc.name, got, tc.want)
		}
	}

	// Only the status differs: the header gives no right and no action.
	cli, other := read(one, "cloud"), read(one, "")
	delete(cli, "status")
	delete(other, "status")
	if !reflect.DeepEqual(cli, other) {
		t.Errorf("the CLI reads %v, others %v", cli, other)
	}
	if code := runAuthzReq(t, f, http.MethodGet, one, f.outsider.ID); code == http.StatusOK {
		t.Error("an outsider read the run")
	}

	// The status goes with the wait.
	setStage(models.TaskStageStatusRunning)
	if got := read(one, "cloud")["status"]; got != "post_plan_running" {
		t.Errorf("a running stage reads %v", got)
	}
	setStage(models.TaskStageStatusPassed)
	setRun(models.RunStatusPostPlanCompleted)
	if got := read(one, "cloud")["status"]; got != "post_plan_completed" {
		t.Errorf("an overridden stage reads %v", got)
	}
	setStage(models.TaskStageStatusAwaitingOverride)
	setRun(models.RunStatusDiscarded)
	if got := read(one, "cloud")["status"]; got != "discarded" {
		t.Errorf("a discarded run reads %v", got)
	}
}
