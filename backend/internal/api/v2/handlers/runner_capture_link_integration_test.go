// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

const captureChangedSentence = "The workspace's repository changed after this run was requested."

func TestCaptureHandoutChecksRecordedRepository(t *testing.T) {
	for _, change := range []string{
		"disconnect", "relink same repository", "replace repository", "delete connection",
		"unrecorded link", "disconnect before final authorization", "disconnect after final authorization",
	} {
		t.Run(change, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			run, cv := f.fetchingRun(t, captureCommit, "refs/pull/7/head")
			var ws models.Workspace
			if err := f.db.Take(&ws, "id = ?", run.WorkspaceID).Error; err != nil {
				t.Fatal(err)
			}
			if change == "unrecorded link" {
				if err := f.db.Model(cv).Updates(map[string]any{
					"vcs_link_generation": nil, "vcs_repository": "", "vcs_connection_id": nil,
				}).Error; err != nil {
					t.Fatal(err)
				}
			}
			item := f.captureClaimed(t, run)
			workspaces := repository.NewWorkspaceRepository(f.db)
			update := func(edit repository.WorkspaceVCSUpdate) {
				t.Helper()
				if _, _, err := workspaces.UpdateVCSLink(t.Context(), ws.ID, edit); err != nil {
					t.Fatal(err)
				}
			}
			disconnect := func() { update(repository.WorkspaceVCSUpdate{Disconnect: true}) }
			switch change {
			case "disconnect":
				disconnect()
			case "relink same repository":
				disconnect()
				update(repository.WorkspaceVCSUpdate{ConnectionID: ws.VCSConnectionID, Repository: &ws.VCSRepository, Branch: &ws.VCSBranch})
			case "replace repository":
				other := "acme/other"
				update(repository.WorkspaceVCSUpdate{Repository: &other})
			case "delete connection":
				if err := repository.NewVCSConnectionRepository(f.db).Delete(*ws.VCSConnectionID); err != nil {
					t.Fatal(err)
				}
			case "disconnect before final authorization":
				const hook = "test:disconnect_before_capture_authorization"
				query := f.db.Callback().Query()
				called := false
				if err := query.After("gorm:query").Register(hook, func(tx *gorm.DB) {
					if !called && tx.Statement.Table == "organizations" && strings.Contains(tx.Statement.SQL.String(), "FOR SHARE") {
						called = true
						disconnect()
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					query.Remove(hook)
					if !called {
						t.Error("final authorization hook did not run")
					}
				})
			}
			rec, artifacts := f.artifacts(t, "wi", item.ID)
			if change == "disconnect after final authorization" {
				if rec.Code != http.StatusOK || artifacts.Clone == nil || artifacts.Clone.Commit != captureCommit {
					t.Fatalf("authorized clone = %d, want the recorded commit", rec.Code)
				}
				disconnect()
				if up := f.upload(t, item.ID, captureCommit, "captured archive"); up.Code != http.StatusOK {
					t.Fatalf("upload after disconnect = %d %s", up.Code, up.Body.String())
				}
				f.complete(t, item.ID, "completed", captureCommit)
				if stored := f.reload(t, item.ID); stored.Status != models.WorkItemStatusCompleted {
					t.Errorf("authorized capture ended %s, want completed", stored.Status)
				}
				return
			}
			code, detail := runnercontract.DecodeError(rec.Body.Bytes())
			if rec.Code != http.StatusForbidden || code != runnercontract.ErrorCodeJobTerminal || detail != captureChangedSentence ||
				artifacts.Clone != nil || strings.Contains(rec.Body.String(), "https://") || strings.Contains(rec.Body.String(), "token") {
				t.Errorf("handout = %d with code %q, want terminal refusal with the fixed sentence and no clone", rec.Code, code)
			}
			storedRun, storedCV := f.state(t, run, cv.ID)
			if stored := f.reload(t, item.ID); stored.Status != models.WorkItemStatusFailed ||
				storedCV.Status != models.ConfigurationVersionStatusErrored || storedRun.Status != models.RunStatusErrored ||
				storedRun.ErrorMessage != captureChangedSentence {
				t.Errorf("work item, version and run = %s, %s, %s, error %q", stored.Status, storedCV.Status, storedRun.Status, storedRun.ErrorMessage)
			}
		})
	}
}

func TestCaptureRefusalReadableWithoutStateRead(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := setupWorkItemRunner(t)
	user := &models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.example"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "run-reader-" + uuid.NewString()[:8]}
	custom, read := "custom", "read"
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: user.ID}
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID}
	grant := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectA, Access: &custom, WorkspaceRuns: &read}
	for _, row := range []any{user, team, member, teamMember, grant} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Delete(grant)
		f.db.Delete(teamMember)
		f.db.Delete(member)
		f.db.Delete(team)
		f.db.Delete(user)
	})
	orgs := repository.NewOrganizationRepository(f.db)
	permissions := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	h := terraform.NewRunHandlerV2(repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs,
		auth.NewService(repository.NewUserRepository(f.db)), nil, repository.NewConfigurationVersionRepository(f.db), nil, nil, nil,
		nil, permissions, nil, nil, nil, repository.NewTaskStageRepository(f.db), nil, nil)
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/api/v2/runs/:id", h.Get)
	for _, refusal := range []bool{true, false} {
		run, _ := f.fetchingRun(t, captureCommit, "")
		item := f.captureClaimed(t, run)
		want := "Execution failed. Private diagnostics are available to authorized readers."
		if refusal {
			if _, _, err := repository.NewWorkspaceRepository(f.db).UpdateVCSLink(t.Context(), run.WorkspaceID, repository.WorkspaceVCSUpdate{Disconnect: true}); err != nil {
				t.Fatal(err)
			}
			rec, _ := f.artifacts(t, "wi", item.ID)
			wantNoHandout(t, rec.Code, rec.Body.String())
			want = captureChangedSentence
		} else {
			f.complete(t, item.ID, "failed", "")
		}
		if allowed, err := permissions.CheckWorkspacePermission(t.Context(), user.ID, run.WorkspaceID, rbac.PermissionFullStateRead, f.projectA); err != nil || allowed {
			t.Fatalf("run reader can read state: allowed %v, error %v", allowed, err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runs/"+run.ID, nil)
		req.Header.Set("X-Test-User", user.ID.String())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		var doc struct {
			Data struct {
				Attributes struct {
					Error string `json:"error-message"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK || doc.Data.Attributes.Error != want {
			t.Errorf("run read = %d, error message %q, want %q (%v)", rec.Code, doc.Data.Attributes.Error, want, err)
		}
	}
}
