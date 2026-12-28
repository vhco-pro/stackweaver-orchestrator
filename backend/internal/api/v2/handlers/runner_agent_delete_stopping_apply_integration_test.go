// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
)

// A canceled apply still stops for a while, and only then uploads the state of what it changed. Deleting
// its workspace, project or organization in that time is refused, because the upload would be too and a
// restore would bring back the older state. Once the apply reported its end the delete goes through, and
// a restore shows the state it left.
func TestDelete_WaitsForACanceledApplyToStoreItsState(t *testing.T) {
	type parent struct {
		// method and path are the delete a client sends. go-tfe takes a safe delete's 409 for one to
		// send again only when its text contains "being processed" and not "locked".
		method, path string
		restore      func(f *claimRouteFixture, workspace *models.Workspace) error
	}
	restoreWorkspace := func(f *claimRouteFixture, w *models.Workspace) error {
		return repository.NewWorkspaceRepository(f.db).Restore(w.ID, uuid.New(), repository.RestoreOptions{})
	}
	for name, tc := range map[string]parent{
		"safe delete of the workspace":  {http.MethodPost, "/api/v2/workspaces/{workspace}/actions/safe-delete", restoreWorkspace},
		"force delete of the workspace": {http.MethodDelete, "/api/v2/workspaces/{workspace}", restoreWorkspace},
		"delete of the organization": {
			http.MethodDelete, "/api/v2/organizations/{organization}",
			func(f *claimRouteFixture, _ *models.Workspace) error {
				return repository.NewOrganizationRepository(f.db).Restore(f.orgA, uuid.New())
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			h := f.handler
			h.stateService = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), h.storageClient,
				state.NewMaterializer(repository.NewStateVersionOutputRepository(f.db), repository.NewStateVersionResourceRepository(f.db), h.cryptoService), h.cryptoService)
			f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil)).POST("/jobs/:id/state", h.UploadState)
			var cfg startRouteCase
			for _, c := range startRouteCases {
				if c.name == "apply" {
					cfg = c
				}
			}
			id, _, token := f.startCompletion(t, cfg)
			var run models.Run
			if err := f.db.Preload("Workspace").Take(&run, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
			upload := func(serial int) {
				t.Helper()
				body := fmt.Appendf(nil, `{"version":4,"serial":%d,"lineage":"stopping","outputs":{},"resources":[]}`, serial)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/state", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+token.Token)
				req.Header.Set("Content-Type", "application/octet-stream")
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("storing the state with serial %d: %d %s", serial, rec.Code, rec.Body.String())
				}
			}
			owner := f.operatorOwner(t)
			orgs, teams, projects := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
			workspaces, runs := repository.NewWorkspaceRepository(f.db), repository.NewRunRepository(f.db)
			users, access := auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, teams, projects)
			workspaceHandler := terraform.NewWorkspaceHandlerV2(workspaces, projects, orgs, nil, teams, nil, runs, users, nil, access, nil, f.db)
			runHandler := terraform.NewRunHandlerV2(runs, workspaces, orgs, users, h.storageClient, nil, nil, nil, nil, nil,
				access, nil, nil, h.cryptoService, repository.NewTaskStageRepository(f.db), nil, nil)
			api := storedAsSentRouter()
			api.POST("/api/v2/runs/:id/actions/cancel", runHandler.Cancel)
			api.POST("/api/v2/workspaces/:id/actions/safe-delete", workspaceHandler.SafeDeleteByID)
			api.DELETE("/api/v2/workspaces/:id", workspaceHandler.DeleteByID)
			api.DELETE("/api/v2/organizations/:name", NewOrganizationHandlerV2(orgs, teams, projects, repository.NewAgentPoolRepository(f.db), users, nil, access, f.db).Delete)
			var org models.Organization
			if err := f.db.Take(&org, "id = ?", f.orgA).Error; err != nil {
				t.Fatal(err)
			}
			path := strings.NewReplacer("{workspace}", run.WorkspaceID, "{organization}", org.Name).Replace(tc.path)
			remove := func() (int, string) {
				t.Helper()
				code, body := storedAsSentCall(t, api, tc.method, path, owner, "")
				return code, string(body)
			}

			upload(1)
			if code, body := storedAsSentCall(t, api, http.MethodPost, "/api/v2/runs/"+id+"/actions/cancel", owner, ""); code != http.StatusAccepted {
				t.Fatalf("canceling the run: %d %s", code, body)
			}

			if code, body := remove(); code != http.StatusConflict || !strings.Contains(body, id) || !strings.Contains(body, "being processed") || strings.Contains(body, "locked") {
				t.Fatalf("%s while the canceled apply stops: %d %s, want 409 that names run %s and is sent again by the stock provider", name, code, body, id)
			}
			upload(2)
			rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "canceled", "phase": "apply"})
			if rec.Code != http.StatusOK {
				t.Fatalf("reporting the end: %d %s", rec.Code, rec.Body.String())
			}
			if code, body := remove(); code != http.StatusNoContent {
				t.Fatalf("%s once the apply has stopped: %d %s", name, code, body)
			}
			if err := tc.restore(f, &run.Workspace); err != nil {
				t.Fatalf("restoring after the %s: %v", name, err)
			}
			latest, err := repository.NewStateVersionRepository(f.db).GetLatest(run.WorkspaceID)
			if err != nil || latest.Serial == nil || *latest.Serial != 2 {
				t.Errorf("the restored state is %+v (%v), want the one the apply left, serial 2", latest, err)
			}
		})
	}
}
