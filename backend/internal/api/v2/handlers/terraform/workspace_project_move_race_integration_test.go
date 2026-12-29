// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestWorkspaceProjectMoveRejectsStaleDeletion(t *testing.T) {
	f := setupForceUnlockFixture(t)
	source, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
	if err != nil {
		t.Fatal(err)
	}
	destination := &models.Project{OrganizationID: f.org.ID, Name: "move-delete-destination"}
	if err := f.db.Create(destination).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", source.ID).Update("project_id", source.ProjectID).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(destination).Error; err != nil {
			t.Error(err)
		}
	})

	path := "/api/v2/workspaces/" + source.ID
	res := httptest.NewRecorder()
	deletion, _ := gin.CreateTestContext(res)
	deletion.Request = httptest.NewRequestWithContext(t.Context(), http.MethodDelete, path, nil)
	deletion.Set("user_id", f.users["project-admin"])
	if !f.handler.authorizeWorkspaceAdmin(deletion, source) {
		t.Fatalf("the source project administrator could not begin deleting the workspace: %d", res.Code)
	}
	// The delete has read and authorized the source. Commit the move before it enters the
	// same deletion transaction the routes call, as if the delete had waited for the lock.
	body := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.ID)
	move := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(body))
	move.Header.Set("X-Test-User", f.users["owner"].String())
	result := httptest.NewRecorder()
	f.router.ServeHTTP(result, move)
	if result.Code != http.StatusOK {
		t.Fatalf("move = %d: %s", result.Code, result.Body)
	}

	if f.handler.deleteWorkspace(deletion, f.users["project-admin"], f.org, source, workspaceDelete{force: true}) || res.Code != http.StatusConflict {
		t.Errorf("the source project administrator's stale delete was not refused with 409: %d", res.Code)
	}
	stored, err := f.handler.workspaceRepo.GetByID(source.ID)
	if err != nil || stored.ProjectID != destination.ID {
		t.Errorf("the workspace did not survive in the destination: %v", err)
	}
}

func TestWorkspaceProjectMoveTransactionRace(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		want int
	}{
		{"revoked source grant", 1, http.StatusForbidden},
		{"deleted destination", 1, http.StatusForbidden},
		{"rollback after project write", 4, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupForceUnlockFixture(t)
			destination := models.Project{OrganizationID: f.org.ID, Name: "move-race-destination"}
			if err := f.db.Create(&destination).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(&destination).Error; err != nil {
					t.Error(err)
				}
			})
			caller := f.users["project-admin"]
			var member models.TeamMember
			if err := f.db.Take(&member, "user_id = ?", caller).Error; err != nil {
				t.Fatal(err)
			}
			admin := "admin"
			grant := models.TeamProjectAccess{TeamID: member.TeamID, ProjectID: destination.ID, Access: &admin}
			if err := f.db.Create(&grant).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(&grant).Error; err != nil {
					t.Error(err)
				}
			})
			reached := false
			f.handler.projectMoveStep = func(step int) error {
				if step != tc.step {
					return nil
				}
				reached = true
				switch tc.name {
				case "revoked source grant":
					err := f.db.Where("team_id = ? AND project_id = ?", member.TeamID, f.projectID).Delete(&models.TeamProjectAccess{}).Error
					if err != nil {
						t.Errorf("revoking source grant: %v", err)
					}
					return err
				case "deleted destination":
					err := f.handler.projectRepo.Delete(destination.ID)
					if err != nil {
						t.Errorf("deleting destination: %v", err)
					}
					return err
				default:
					return errors.New("injected refusal after changing the project")
				}
			}
			response := patchWorkspaceProject(t, f, caller, destination.ID, "race edit")
			if !reached || response.Code != tc.want {
				t.Fatalf("reached step %d = %v, move = %d, want %d: %s", tc.step, reached, response.Code, tc.want, response.Body)
			}
			stored, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.ProjectID != f.projectID || stored.Description != "" {
				t.Errorf("refused move stored project %s and description %q", stored.ProjectID, stored.Description)
			}
			var events int64
			if err := f.db.Model(&models.AuditLog{}).Where("resource_ref = ? AND action = ?", f.workspaceID, "move").Count(&events).Error; err != nil || events != 0 {
				t.Errorf("refused move recorded %d move events: %v", events, err)
			}
		})
	}
}

func patchWorkspaceProject(t *testing.T, f *forceUnlockFixture, caller, project uuid.UUID, description string) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"data":{"type":"workspaces","attributes":{"description":%q},"relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, description, project)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/v2/workspaces/"+f.workspaceID, strings.NewReader(body))
	req.Header.Set("X-Test-User", caller.String())
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, req)
	return response
}

func TestWorkspaceProjectMoveRejectsStalePreview(t *testing.T) {
	f := setupForceUnlockFixture(t)
	source, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
	if err != nil {
		t.Fatal(err)
	}
	destination := models.Project{OrganizationID: f.org.ID, Name: "move-preview-destination"}
	if err := f.db.Create(&destination).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", source.ID).Update("project_id", source.ProjectID).Error; err != nil {
			t.Error(err)
		}
		if err := f.db.Delete(&destination).Error; err != nil {
			t.Error(err)
		}
	})
	path := "/api/v2/workspaces/" + source.ID
	f.router.GET("/api/v2/workspaces/:id/project-move", f.handler.PreviewProjectMove)
	preview := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path+"/project-move?filter%5Bproject%5D="+destination.ID.String(), nil)
	request.Header.Set("X-Test-User", f.users["owner"].String())
	f.router.ServeHTTP(preview, request)
	var doc struct {
		Data struct {
			Attributes struct {
				Version string `json:"workspace-version"`
			}
		}
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &doc) != nil {
		t.Fatalf("preview = %d: %s", preview.Code, preview.Body)
	}
	version := doc.Data.Attributes.Version
	if version == "" {
		t.Error("preview has no workspace version")
		version = source.ProjectID.String() + "/" + source.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}

	move := patchWorkspaceProject(t, f, f.users["owner"], destination.ID, "moved in another tab")
	if move.Code != http.StatusOK {
		t.Fatalf("other tab move = %d: %s", move.Code, move.Body)
	}
	for _, project := range []uuid.UUID{destination.ID, source.ProjectID} {
		body := fmt.Sprintf(`{"data":{"type":"workspaces","attributes":{"description":"stale edit"},"relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, project)
		confirm := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path+"?expected-workspace-version="+url.QueryEscape(version), strings.NewReader(body))
		confirm.Header.Set("X-Test-User", f.users["owner"].String())
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, confirm)
		if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "workspace-move-preview-stale") {
			t.Errorf("stale confirmation to %s = %d, want the workspace conflict: %s", project, res.Code, res.Body)
		}
		stored, err := f.handler.workspaceRepo.GetByID(source.ID)
		if err != nil || stored.ProjectID != destination.ID || stored.Description != "moved in another tab" {
			t.Fatalf("reading workspace after stale confirmation: %+v, %v", stored, err)
		}
	}
}

func TestWorkspaceProjectMoveOrdersAPIRun(t *testing.T) {
	for _, moveFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("move first=%t", moveFirst), func(t *testing.T) {
			f := setupForceUnlockFixture(t)
			seed := func(row any) {
				t.Helper()
				require.NoError(t, f.db.Create(row).Error)
				t.Cleanup(func() {
					if err := f.db.Delete(row).Error; err != nil {
						t.Errorf("deleting %T: %v", row, err)
					}
				})
			}
			pool := models.AgentPool{OrganizationID: f.org.ID, Name: "move-race-source", OrganizationScoped: true}
			seed(&pool)
			hosted := models.NewHostedPool(f.org.ID)
			seed(hosted)
			destination := models.Project{OrganizationID: f.org.ID, Name: "move-run-destination"}
			seed(&destination)
			require.NoError(t, f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Updates(map[string]any{
				"default_execution_mode": "agent", "default_agent_pool_id": pool.ID, "settings_overwritten": true,
			}).Error)
			t.Cleanup(func() {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Update("default_agent_pool_id", nil).Error; err != nil {
					t.Error(err)
				}
			})
			cv := models.ConfigurationVersion{WorkspaceID: f.workspaceID, Status: models.ConfigurationVersionStatusUploaded}
			seed(&cv)
			t.Cleanup(func() {
				if err := f.db.Where("workspace_id = ?", f.workspaceID).Delete(&models.Run{}).Error; err != nil {
					t.Error(err)
				}
			})

			resolver := middleware.NewDBOrgResolver(f.db)
			runs := NewRunHandlerV2(f.handler.runRepo, f.handler.workspaceRepo, f.orgRepo, f.handler.authService, nil,
				repository.NewConfigurationVersionRepository(f.db), f.handler.vcsConnectionRepo, nil, nil,
				repository.NewRunPhaseStateRepository(f.db), f.rbac, nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, resolver)
			f.router.POST("/api/v2/runs", runs.Create)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			owner := f.users["owner"]
			queue := func() *httptest.ResponseRecorder {
				body := fmt.Sprintf(`{"data":{"type":"runs","attributes":{"plan-only":true},"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, f.workspaceID)
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/runs", strings.NewReader(body))
				req.Header.Set("X-Test-User", owner.String())
				res := httptest.NewRecorder()
				f.router.ServeHTTP(res, req)
				return res
			}
			var wantProject, wantPool uuid.UUID
			var queued, moved *httptest.ResponseRecorder
			if moveFirst {
				result := make(chan *httptest.ResponseRecorder, 1)
				f.handler.projectMoveStep = func(step int) error {
					if step == 1 {
						go func() { result <- queue() }()
						return waitForWorkspaceMutationWaiter(ctx, f.db, f.workspaceID)
					}
					return nil
				}
				moved = patchWorkspaceProject(t, f, owner, destination.ID, "moved")
				require.Equal(t, http.StatusOK, moved.Code, "%s", moved.Body)
				queued = <-result
				wantProject, wantPool = destination.ID, hosted.ID
			} else {
				queued = queue()
				moved = patchWorkspaceProject(t, f, owner, destination.ID, "moved")
				require.Equal(t, http.StatusUnprocessableEntity, moved.Code, "%s", moved.Body)
				require.Contains(t, moved.Body.String(), "unfinished-run")
				wantProject, wantPool = f.projectID, pool.ID
			}
			require.Equal(t, http.StatusCreated, queued.Code, "%s", queued.Body)
			var stored []models.Run
			require.NoError(t, f.db.Preload("Workspace").Find(&stored, "workspace_id = ?", f.workspaceID).Error)
			require.Len(t, stored, 1)
			require.Equal(t, wantProject, stored[0].Workspace.ProjectID)
			require.Equal(t, &wantPool, stored[0].AgentPoolID)
			require.Nil(t, stored[0].RunnerID)
			status, err := repository.HostedQueue(f.db, hosted.ID, 0)
			require.NoError(t, err)
			require.Zero(t, status.InFlight)
			if moveFirst {
				require.Equal(t, 1, status.Queued)
			} else {
				require.Zero(t, status.Queued)
			}
		})
	}
}

func waitForWorkspaceMutationWaiter(ctx context.Context, db *gorm.DB, workspaceID string) error {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		err := db.WithContext(ctx).Raw(`
			SELECT EXISTS (
				SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND NOT granted AND objsubid = 1
				AND classid::bigint = ((hashtextextended(?, 0) >> 32) & 4294967295)
				AND objid::bigint = (hashtextextended(?, 0) & 4294967295)
			)`, workspaceID, workspaceID).Scan(&waiting).Error
		if err != nil {
			return fmt.Errorf("checking the workspace guard's waiter: %w", err)
		}
		if waiting {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for a request at the workspace guard: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

func TestWorkspaceProjectMoveCompetingCallers(t *testing.T) {
	f := setupForceUnlockFixture(t)
	first := models.Project{OrganizationID: f.org.ID, Name: "move-first"}
	second := models.Project{OrganizationID: f.org.ID, Name: "move-second"}
	for _, project := range []*models.Project{&first, &second} {
		require.NoError(t, f.db.Create(project).Error)
		t.Cleanup(func() {
			if err := f.db.Delete(project).Error; err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(func() {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
			t.Error(err)
		}
	})
	delegated := f.users["project-admin"]
	var member models.TeamMember
	require.NoError(t, f.db.Take(&member, "user_id = ?", delegated).Error)
	admin := "admin"
	grant := models.TeamProjectAccess{TeamID: member.TeamID, ProjectID: second.ID, Access: &admin}
	require.NoError(t, f.db.Create(&grant).Error)
	t.Cleanup(func() {
		if err := f.db.Delete(&grant).Error; err != nil {
			t.Error(err)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	secondResult := make(chan *httptest.ResponseRecorder, 1)
	var waitingStarted atomic.Bool
	f.handler.projectMoveStep = func(step int) error {
		if step != 1 || !waitingStarted.CompareAndSwap(false, true) {
			return nil
		}
		go func() {
			body := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, second.ID)
			req := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/api/v2/workspaces/"+f.workspaceID, strings.NewReader(body))
			req.Header.Set("X-Test-User", delegated.String())
			res := httptest.NewRecorder()
			f.router.ServeHTTP(res, req)
			secondResult <- res
		}()
		return waitForWorkspaceMutationWaiter(ctx, f.db, f.workspaceID)
	}

	result := patchWorkspaceProject(t, f, f.users["owner"], first.ID, "winning move")
	require.Equal(t, http.StatusOK, result.Code, "%s", result.Body)
	waiting := <-secondResult
	require.Equal(t, http.StatusForbidden, waiting.Code, "%s", waiting.Body)
	require.Contains(t, waiting.Body.String(), errWorkspaceMoveForbidden.Error())
	stored, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
	require.NoError(t, err)
	require.Equal(t, first.ID, stored.ProjectID)
	require.Equal(t, "winning move", stored.Description)
	var events []models.AuditLog
	require.NoError(t, f.db.Find(&events, "resource_ref = ? AND action = ?", f.workspaceID, "move").Error)
	require.Len(t, events, 1)
	require.Equal(t, &first.ID, events[0].ProjectID)
}

func TestWorkspaceProjectMoveOrdersWorkspaceEdit(t *testing.T) {
	for _, moveFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("move first=%t", moveFirst), func(t *testing.T) {
			f := setupForceUnlockFixture(t)
			destination := models.Project{OrganizationID: f.org.ID, Name: "move-edit-destination"}
			require.NoError(t, f.db.Create(&destination).Error)
			t.Cleanup(func() {
				if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
					t.Error(err)
				}
				if err := f.db.Delete(&destination).Error; err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			path := "/api/v2/workspaces/" + f.workspaceID
			edit := func() *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(ctx, http.MethodPatch, path, strings.NewReader(`{"data":{"type":"workspaces","attributes":{"description":"ordinary edit"}}}`))
				req.Header.Set("X-Test-User", f.users["project-admin"].String())
				res := httptest.NewRecorder()
				f.router.ServeHTTP(res, req)
				return res
			}
			body := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.ID)
			req := httptest.NewRequestWithContext(ctx, http.MethodPatch, path, strings.NewReader(body))
			req.Header.Set("X-Test-User", f.users["owner"].String())
			move := httptest.NewRecorder()
			wantDescription := "ordinary edit"
			if moveFirst {
				result := make(chan *httptest.ResponseRecorder, 1)
				f.handler.projectMoveStep = func(step int) error {
					if step == 1 {
						go func() { result <- edit() }()
						return waitForWorkspaceMutationWaiter(ctx, f.db, f.workspaceID)
					}
					return nil
				}
				f.router.ServeHTTP(move, req)
				require.Equal(t, http.StatusOK, move.Code, "%s", move.Body)
				waiting := <-result
				require.Equal(t, http.StatusConflict, waiting.Code, "%s", waiting.Body)
				require.Contains(t, waiting.Body.String(), "workspace-project-changed")
				wantDescription = ""
			} else {
				saved := edit()
				require.Equal(t, http.StatusOK, saved.Code, "%s", saved.Body)
				f.router.ServeHTTP(move, req)
				require.Equal(t, http.StatusOK, move.Code, "%s", move.Body)
			}
			stored, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
			require.NoError(t, err)
			require.Equal(t, destination.ID, stored.ProjectID)
			require.Equal(t, wantDescription, stored.Description)
		})
	}
}

func TestWorkspaceProjectMoveDeletionOrders(t *testing.T) {
	t.Run("workspace deletion wins", func(t *testing.T) {
		f := setupForceUnlockFixture(t)
		source, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
		require.NoError(t, err)
		destination := models.Project{OrganizationID: f.org.ID, Name: "move-delete-destination"}
		require.NoError(t, f.db.Create(&destination).Error)
		t.Cleanup(func() {
			if err := f.db.Delete(&destination).Error; err != nil {
				t.Error(err)
			}
		})
		owner := f.users["owner"]
		path := "/api/v2/workspaces/" + f.workspaceID
		req := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, path, nil)
		req.Header.Set("X-Test-User", owner.String())
		deletion := httptest.NewRecorder()
		f.router.ServeHTTP(deletion, req)
		require.Equal(t, http.StatusNoContent, deletion.Code, "%s", deletion.Body)

		// The move loaded its workspace before the delete and enters the normal move path
		// with that same routed row after the delete commits.
		response := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(response)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, nil)
		c.Set("user_id", owner)
		body := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.ID)
		var update UpdateWorkspaceRequestV2
		require.NoError(t, json.Unmarshal([]byte(body), &update))
		require.True(t, f.handler.maybeMoveWorkspace(c, source, &update, false))
		require.Equal(t, http.StatusNotFound, response.Code, "%s", response.Body)
		var events int64
		require.NoError(t, f.db.Model(&models.AuditLog{}).Where("resource_ref = ? AND action = ?", f.workspaceID, "move").Count(&events).Error)
		require.Zero(t, events)
	})

	t.Run("move wins against destination deletion", func(t *testing.T) {
		f := setupForceUnlockFixture(t)
		destination := models.Project{OrganizationID: f.org.ID, Name: "move-delete-destination"}
		require.NoError(t, f.db.Create(&destination).Error)
		t.Cleanup(func() {
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).Update("project_id", f.projectID).Error; err != nil {
				t.Error(err)
			}
			if err := f.db.Delete(&destination).Error; err != nil {
				t.Error(err)
			}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		deletion := make(chan error, 1)
		f.handler.projectMoveStep = func(step int) error {
			if step == 2 {
				go func() { deletion <- f.handler.projectRepo.WithContext(ctx).Delete(destination.ID) }()
				awaitLockOn(t, f.db, "projects")
			}
			return nil
		}
		move := patchWorkspaceProject(t, f, f.users["owner"], destination.ID, "moved")
		require.Equal(t, http.StatusOK, move.Code, "%s", move.Body)
		var owns *repository.ProjectOwnsError
		require.ErrorAs(t, <-deletion, &owns)
		stored, err := f.handler.workspaceRepo.GetByID(f.workspaceID)
		require.NoError(t, err)
		require.Equal(t, destination.ID, stored.ProjectID)
	})
}

func TestWorkspaceMoveHoldsTheVCSConnectionThroughCommit(t *testing.T) {
	f := setupForceUnlockFixture(t)
	destination := models.Project{OrganizationID: f.org.ID, Name: "move-vcs-destination"}
	require.NoError(t, f.db.Create(&destination).Error)
	conn := models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, AccountName: "move-vcs"}
	require.NoError(t, f.db.Create(&conn).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).
			Updates(map[string]any{"project_id": f.projectID, "vcs_connection_id": nil, "vcs_repository": ""}).Error)
		require.NoError(t, f.db.Delete(&destination).Error)
		require.NoError(t, f.db.Delete(&conn).Error)
	})
	require.NoError(t, f.db.Model(&models.Workspace{}).Where("id = ?", f.workspaceID).
		Updates(map[string]any{"vcs_connection_id": conn.ID, "vcs_repository": "acme/infra"}).Error)
	reached := false
	f.handler.projectMoveStep = func(step int) error {
		if step != 3 {
			return nil
		}
		reached = true
		var id uuid.UUID
		err := f.db.Raw("SELECT id FROM vcs_connections WHERE id = ? FOR UPDATE NOWAIT", conn.ID).Scan(&id).Error
		require.ErrorContains(t, err, "SQLSTATE 55P03")
		return nil
	}
	response := patchWorkspaceProject(t, f, f.users["owner"], destination.ID, "move with the current connection")
	require.True(t, reached)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
}
