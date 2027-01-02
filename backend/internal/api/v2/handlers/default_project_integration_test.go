// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

func TestProjectDelete_DefaultProject(t *testing.T) {
	f := setupOrgVersionFixture(t)
	orgRepo := repository.NewOrganizationRepository(f.db)
	teamRepo := repository.NewTeamRepository(f.db)
	projectRepo := repository.NewProjectRepository(f.db)
	poolRepo := repository.NewAgentPoolRepository(f.db)
	authSvc := auth.NewService(repository.NewUserRepository(f.db))
	rbacSvc := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, poolRepo, repository.NewTagBindingRepository(f.db), authSvc, nil, rbacSvc)
	organizations := NewOrganizationHandlerV2(orgRepo, teamRepo, poolRepo, authSvc, nil, rbacSvc, f.db)
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)
	router.DELETE("/api/v2/organizations/:name", organizations.Delete)

	for _, name := range []string{"default", "renamed"} {
		for _, byID := range []bool{false, true} {
			route := "by name"
			if byID {
				route = "by ID"
			}
			t.Run(name+"/"+route, func(t *testing.T) {
				org := f.createOrg(t, "default-delete-"+strings.ReplaceAll(route, " ", "-")+"-"+name+"-"+f.sfx)
				var project models.Project
				require.NoError(t, f.db.Take(&project, "organization_id = ?", org.ID).Error)
				orgPath := "/api/v2/organizations/" + org.Name
				projectPath := orgPath + "/projects/" + name
				if byID {
					projectPath = "/api/v2/projects/" + project.ID.String()
				}

				if name != project.Name {
					require.NoError(t, f.db.Model(&project).Update("name", name).Error)
					replacement := models.Project{OrganizationID: org.ID, Name: "default"}
					require.NoError(t, projectRepo.Create(&replacement))
					code, body := storedAsSentCall(t, router, http.MethodDelete, orgPath+"/projects/default", f.creator.ID, "")
					require.Equal(t, http.StatusNoContent, code, string(body))
				}
				code, body := storedAsSentCall(t, router, http.MethodDelete, projectPath, f.creator.ID, "")
				if code != http.StatusConflict || !strings.Contains(string(body), "The organization's default project cannot be deleted.") {
					t.Errorf("deleting the default project = %d (%s), want 409 with the default project reason", code, body)
				}
				code, body = storedAsSentCall(t, f.router, http.MethodGet, orgPath, f.creator.ID, "")
				require.Equal(t, http.StatusOK, code, string(body))
				var response struct {
					Data struct {
						Relationships map[string]struct {
							Data struct{ ID, Type string }
						}
					}
				}
				require.NoError(t, json.Unmarshal(body, &response))
				link := response.Data.Relationships["default-project"].Data
				require.Equal(t, project.ID.String(), link.ID)
				require.Equal(t, "projects", link.Type)

				t.Cleanup(func() {
					_, err := orgRepo.Purge(org.ID, true)
					require.NoError(t, err)
				})
				code, body = storedAsSentCall(t, router, http.MethodDelete, orgPath, f.creator.ID, "")
				require.Equal(t, http.StatusNoContent, code, string(body))
				require.Error(t, f.db.Take(&models.Project{}, "id = ?", project.ID).Error)
			})
		}
	}
}
