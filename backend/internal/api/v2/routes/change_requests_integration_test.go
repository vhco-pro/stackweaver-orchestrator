// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestChangeRequestWrites(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	if redisDB := os.Getenv("TEST_REDIS_DB"); redisDB != "" {
		t.Setenv("REDIS_DB", redisDB)
	} else {
		t.Setenv("REDIS_HOST", "127.0.0.1")
		t.Setenv("REDIS_PORT", "1")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	db = db.Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	t.Cleanup(func() {
		if err := db.Rollback().Error; err != nil {
			t.Error(err)
		}
	})

	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	suffix := uuid.NewString()[:8]
	user := &models.User{ZitadelSubject: "change-requests-" + suffix, Email: "change-requests-" + suffix + "@test.local"}
	org := &models.Organization{Name: "change-requests-" + suffix}
	seed(user, org)
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "project"}
	member := &models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID}
	seed(owners, project, member,
		&models.TeamMember{TeamID: owners.ID, UserID: user.ID})
	workspace := &models.Workspace{ID: "ws-" + suffix, ProjectID: project.ID, Name: "workspace"}
	seed(workspace)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, token, err := keys.CreateUserToken(user.ID, "change requests", nil)
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	f := &writerFixture{db: db, token: token, router: buildHarnessRouter(t, db, authService, harnessIdentity{})}

	wsPath := "/api/v2/workspaces/" + workspace.ID
	orgPath := "/api/v2/organizations/" + org.Name

	t.Run("change request archive permission", func(t *testing.T) {
		request := &models.ChangeRequest{WorkspaceID: workspace.ID, Subject: "Check the network", CreatedBy: user.ID}
		seed(request)
		for _, access := range []struct {
			level      string
			canArchive bool
			status     int
		}{
			{"read", false, http.StatusForbidden},
			{"write", true, http.StatusOK},
		} {
			t.Run(access.level, func(t *testing.T) {
				name := "change-" + access.level + "-" + suffix
				member := &models.User{ZitadelSubject: name, Email: name + "@test.local"}
				team := &models.Team{OrganizationID: org.ID, Name: name}
				seed(member, team)
				seed(&models.OrganizationMember{UserID: member.ID, OrganizationID: org.ID},
					&models.TeamMember{UserID: member.ID, TeamID: team.ID},
					&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: workspace.ID, Access: &access.level})
				_, token, err := keys.CreateUserToken(member.ID, name, nil)
				if err != nil {
					t.Fatal(err)
				}
				client := &writerFixture{db: db, token: token, router: f.router}
				rec := client.send(t, http.MethodGet, wsPath+"/change-requests", "")
				var list struct {
					Data []struct {
						ID         string
						Attributes struct {
							CanArchive *bool `json:"can-archive"`
						}
					}
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("listing change requests = %d, want 200: %s", rec.Code, rec.Body)
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
					t.Fatal(err)
				}
				if len(list.Data) != 1 || list.Data[0].ID != request.ID {
					t.Fatalf("listing change requests does not show the open request: %s", rec.Body)
				}
				canArchive := list.Data[0].Attributes.CanArchive
				if canArchive == nil || *canArchive != access.canArchive {
					t.Errorf("listing change requests should report can-archive=%t: %s", access.canArchive, rec.Body)
				}
				rec = client.send(t, http.MethodPatch, "/api/v2/workspaces/change-requests/"+request.ID, "")
				if rec.Code != access.status {
					t.Errorf("archiving change request = %d, want %d: %s", rec.Code, access.status, rec.Body)
				}
			})
		}
	})

	t.Run("bulk change request subject length", func(t *testing.T) {
		path := orgPath + "/explorer/bulk-actions"
		file := func(subject string) *httptest.ResponseRecorder {
			t.Helper()
			body := `{"data":{"type":"bulk_actions","attributes":{"action_type":"change_requests","action_inputs":{"subject":"` +
				subject + `","message":"Update the module"},"target_ids":["` + workspace.ID + `"]}}}`
			return f.send(t, http.MethodPost, path, body)
		}
		if rec := file(strings.Repeat("é", 255)); rec.Code != http.StatusCreated {
			t.Fatalf("filing a 255-character subject = %d, want 201: %s", rec.Code, rec.Body)
		}
		subject := strings.Repeat("x", 256)
		rec := file(subject)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "action_inputs.subject") ||
			!strings.Contains(rec.Body.String(), "255 characters") {
			t.Fatalf("filing a 256-character subject = %d, want 422 with a subject limit: %s", rec.Code, rec.Body)
		}
		var count int64
		if err := db.Model(&models.ChangeRequest{}).Where("workspace_id = ? AND subject = ?", workspace.ID, subject).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("stored %d change requests with the oversized subject, want 0", count)
		}
	})
}
