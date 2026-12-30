// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A prepare item runs a command in the pool's network, so the pool must allow the run's workspace
// when a launcher claims it, as for the run itself. A refusal ends the run with the text a refused
// run gets (D4, AC-03).
func TestPreparationPoolPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		revoke   func(t *testing.T, f *workItemRunnerFixture, workspace string)
		excluded bool
		// report ends the attempt as a launcher that could not start it does, instead of a token request.
		report bool
	}{
		{name: "the project is removed from the pool", revoke: removeProject},
		{name: "the workspace is excluded", excluded: true, revoke: func(t *testing.T, f *workItemRunnerFixture, workspace string) {
			// Only a pool open to the whole organization has an exclusion list.
			if err := f.db.Model(&models.AgentPool{}).Where("id = ?", f.poolA).Update("organization_scoped", true).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", f.poolA, workspace).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Exec("DELETE FROM agent_pool_excluded_workspaces WHERE workspace_id = ?", workspace) })
		}},
		{name: "a failed start of a pool that no longer allows it", revoke: removeProject, report: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r := f.preparedRun(t, customSettings(), "")
			tc.revoke(t, f, r.run.WorkspaceID)

			base := "/api/v2/runner/jobs/" + r.item.ID
			if rec := runnerDo(t, f.r, "a2", http.MethodPost, base+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a2")}); rec.Code != http.StatusOK {
				t.Fatalf("claiming: %d %s", rec.Code, rec.Body.String())
			}
			if tc.report {
				// A launcher reports with its own key, as the production route lets it.
				launcher := f.router(func(authed *gin.RouterGroup) { authed.POST("/jobs/:id/complete", f.h.JobComplete) })
				rec := runnerDo(t, launcher, "a2", http.MethodPost, base+"/complete", JobCompleteRequest{RunnerID: f.keyRunner("a2"), Attempt: 1, Status: "failed", ErrorMessage: "no capacity"})
				if rec.Code != http.StatusOK {
					t.Fatalf("reporting the failed start: %d %s", rec.Code, rec.Body.String())
				}
			} else if code, tok := f.mintJobToken(t, f.r, f.svc, "a2", r.item.ID, "wp"); code == http.StatusOK {
				t.Fatalf("a refused item got a job token: %+v", tok)
			}

			var workspace models.Workspace
			if err := f.db.First(&workspace, "id = ?", r.run.WorkspaceID).Error; err != nil {
				t.Fatal(err)
			}
			var pool models.AgentPool
			if err := f.db.First(&pool, "id = ?", f.poolA).Error; err != nil {
				t.Fatal(err)
			}
			var project models.Project
			if err := f.db.First(&project, "id = ?", f.projectA).Error; err != nil {
				t.Fatal(err)
			}
			want := runRefusal(pool.Name, workspace.Name, project.Name, deref(r.item.AgentPoolSource), tc.excluded)
			var run models.Run
			if err := f.db.First(&run, "id = ?", r.run.ID).Error; err != nil {
				t.Fatal(err)
			}
			cv, p, items := f.version(t, r.cv.ID), f.preparations(t, r.cv.ID), f.prepareItems(t, r.run)
			got := fmt.Sprintf("run %s %q\nversion %s %q\npreparation %s %q\nitem %s %q",
				run.Status, run.ErrorMessage, cv.Status, cv.ErrorMessage, p[0].Status, p[0].ErrorMessage, items[0].Status, items[0].ErrorMessage)
			wanted := fmt.Sprintf("run %s %q\nversion %s %q\npreparation %s %q\nitem %s %q",
				models.RunStatusErrored, want, models.ConfigurationVersionStatusErrored, want,
				models.PreparationStatusFailed, want, models.WorkItemStatusFailed, want)
			if got != wanted {
				t.Errorf("got\n%s\nwant\n%s", got, wanted)
			}
		})
	}
}

// removeProject takes back what let the run's workspace use the pool.
func removeProject(t *testing.T, f *workItemRunnerFixture, workspace string) {
	t.Helper()
	if err := f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("DELETE FROM agent_pool_allowed_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", f.poolA, workspace).Error; err != nil {
		t.Fatal(err)
	}
}
