// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestDeleteConflictsWithWorkspaceLocks(t *testing.T) {
	for _, resource := range []string{"project", "organization", "workspace"} {
		for _, kind := range []string{"workspace", "state"} {
			t.Run(resource+"/"+kind, func(t *testing.T) {
				f := setupOrgVersionFixture(t)
				org := f.createOrg(t, "locked-"+uuid.NewString()[:8])
				f.workspaceIn(t, org, "unlocked-sibling", "")
				ws := f.workspaceIn(t, org, "held-workspace", "")
				t.Cleanup(func() {
					if err := f.db.Unscoped().Delete(org).Error; err != nil {
						t.Errorf("cleaning up organization: %v", err)
					}
				})
				orgs := repository.NewOrganizationRepository(f.db)
				teams := repository.NewTeamRepository(f.db)
				projects := repository.NewProjectRepository(f.db)
				workspaces := repository.NewWorkspaceRepository(f.db)
				if resource == "project" {
					// The first project is the organization's default and cannot be deleted on its own.
					held := &models.Project{OrganizationID: org.ID, Name: "held-project"}
					if err := projects.Create(held); err != nil {
						t.Fatalf("creating the held project: %v", err)
					}
					if err := f.db.Model(ws).UpdateColumn("project_id", held.ID).Error; err != nil {
						t.Fatalf("moving the held workspace: %v", err)
					}
					ws.ProjectID = held.ID
				}
				users := auth.NewService(repository.NewUserRepository(f.db))
				h := terraform.NewWorkspaceHandlerV2(workspaces, projects, orgs, nil, teams, nil, nil, users, nil,
					rbac.NewServiceWithTeams(orgs, teams, projects), nil, f.db)
				router := tombstoneDeleteRouter(f)
				router.POST("/api/v2/workspaces/:id/actions/lock", h.Lock)
				router.POST("/api/v2/workspaces/:id/actions/unlock", h.Unlock)
				router.DELETE("/api/v2/workspaces/:id", h.DeleteByID)
				path := "/api/v2/workspaces/" + ws.ID
				holder := f.creator.Email
				release := func() {
					t.Helper()
					if code, body := storedAsSentCall(t, router, http.MethodPost, path+"/actions/unlock", f.creator.ID, ""); code != http.StatusOK {
						t.Fatalf("unlock = %d (%s)", code, body)
					}
				}
				if kind == "workspace" {
					if code, body := storedAsSentCall(t, router, http.MethodPost, path+"/actions/lock", f.creator.ID, ""); code != http.StatusOK {
						t.Fatalf("lock = %d (%s)", code, body)
					}
				} else {
					holder = "token-state-holder"
					locks := repository.NewStateLockRepository(f.db)
					lock := &models.StateLock{WorkspaceID: ws.ID, LockID: "held-state", LockedBy: &holder, ExpiresAt: time.Now().Add(time.Hour)}
					if err := locks.AcquireLock(lock); err != nil {
						t.Fatal(err)
					}
					release = func() {
						t.Helper()
						if err := locks.Delete(ws.ID, lock.LockID); err != nil {
							t.Fatal(err)
						}
					}
				}
				call := func(path string) (int, []byte) {
					return storedAsSentCall(t, router, http.MethodDelete, path, f.creator.ID, "")
				}
				switch resource {
				case "workspace":
					if code, body := call(path); code != http.StatusNoContent {
						t.Fatalf("force delete = %d (%s)", code, body)
					}
				case "project", "organization":
					target := "/api/v2/projects/" + ws.ProjectID.String()
					if resource == "organization" {
						target = "/api/v2/organizations/" + org.Name
					}
					if code, body := call(target); code != http.StatusConflict || !strings.Contains(string(body), ws.Name) || !strings.Contains(string(body), holder) {
						t.Fatalf("delete = %d (%s), want 409 naming %s and %s", code, body, ws.Name, holder)
					}
					if _, err := workspaces.GetByID(ws.ID); err != nil {
						t.Fatalf("refused delete changed workspace: %v", err)
					}
					release()
					if code, body := call(target); code != http.StatusNoContent {
						t.Fatalf("delete after unlock = %d (%s)", code, body)
					}
				}
				var got models.Workspace
				if err := f.db.Unscoped().Take(&got, "id = ?", ws.ID).Error; err != nil || !got.DeletedAt.Valid {
					t.Errorf("no workspace tombstone after delete: %v", err)
				}
			})
		}
	}
}
