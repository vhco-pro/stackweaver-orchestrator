// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

type runIncludeResource struct {
	jsonapi.ResourceID
	Attributes    map[string]any
	Relationships json.RawMessage
	Links         json.RawMessage
}

func TestRunIncludesUseStandaloneReads(t *testing.T) {
	f := setupRunAuthzFixture(t)
	h := f.handler
	h.phaseStateRepo = repository.NewRunPhaseStateRepository(f.db)
	ws, err := h.workspaceRepo.GetByID(f.workspaceID)
	require.NoError(t, err)
	ws.Locked = true
	require.NoError(t, f.db.Model(ws).Updates(map[string]any{
		"locked": true, "structured_run_output_enabled": true,
	}).Error)
	w := NewWorkspaceHandlerV2(h.workspaceRepo, repository.NewProjectRepository(f.db), h.orgRepo, nil,
		repository.NewTeamRepository(f.db), nil, h.runRepo, h.authService, nil, h.rbacService, nil, f.db)
	h.SetWorkspaceReader(w)

	stage := seedStage(t, f, f.runID, models.TaskStagePostPlan)
	run, err := h.runRepo.GetByID(f.runID)
	require.NoError(t, err)
	now := time.Now()
	run.StartedAt, run.PlanCompletedAt = &now, &now
	run.SavePlan = true
	require.NoError(t, json.Unmarshal([]byte(`{"resource_changes":[{"address":"terraform_data.fixture","change":{"actions":["create"],"after":{"value":"private-plan-value"}}}]}`), &run.PlanOutput))
	require.NoError(t, f.db.Save(run).Error)

	reader := func(access string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		user := models.User{ID: id, ZitadelSubject: id.String(), Email: id.String() + "@test.local"}
		team := models.Team{OrganizationID: ws.Project.OrganizationID, Name: id.String()}
		member := models.OrganizationMember{ID: uuid.New(), OrganizationID: team.OrganizationID, UserID: id}
		runs, state := "read", "read-outputs"
		require.NoError(t, f.db.Create(&user).Error)
		require.NoError(t, f.db.Create(&team).Error)
		t.Cleanup(func() {
			for _, row := range []any{&team, &member, &user} {
				if err := f.db.Delete(row).Error; err != nil {
					t.Error(err)
				}
			}
		})
		for _, row := range []any{
			&member,
			&models.TeamMember{TeamID: team.ID, UserID: id},
			&models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: ws.ID, Access: &access, Runs: &runs, StateVersions: &state},
		} {
			require.NoError(t, f.db.Create(row).Error)
		}
		return id
	}
	var foreign models.OrganizationMember
	require.NoError(t, f.db.Take(&foreign, "user_id = ?", f.outsider.ID).Error)
	foreignProject := models.Project{OrganizationID: foreign.OrganizationID, Name: "foreign include project"}
	require.NoError(t, f.db.Create(&foreignProject).Error)
	t.Cleanup(func() {
		if err := f.db.Delete(&foreignProject).Error; err != nil {
			t.Error(err)
		}
	})

	logtoken.SetSecret([]byte("fixture-signing-key"))
	t.Cleanup(func() { logtoken.SetSecret(nil) })
	credentialID := uuid.New()
	router := gin.New()
	router.Use(func(c *gin.Context) {
		id, _ := uuid.Parse(c.GetHeader("X-Test-User"))
		c.Set("user_id", id)
		key := c.GetHeader("X-Test-Key")
		orgID := ws.Project.OrganizationID
		projectID := ws.ProjectID
		if id == f.outsider.ID {
			orgID = foreign.OrganizationID
			projectID = foreignProject.ID
		}
		var scope string
		switch key {
		case "project":
			scope = "project:" + projectID.String() + ":read"
		case "organization":
			scope = "org:" + orgID.String() + ":read"
		default:
			c.Set(auth.BrowserSessionContextKey, &models.BrowserSession{ID: credentialID})
			return
		}
		c.Set("api_key_id", credentialID)
		c.Set("token_kind", models.APIKeyKindOrg)
		c.Set("token_org_id", orgID)
		apiKey := &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &orgID, UserID: &id, Scopes: []string{scope}}
		c.Set("api_key", apiKey)
		subject, scoped, err := rbac.SubjectForAPIKey(apiKey, nil)
		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
		}
		if scoped {
			c.Request = c.Request.WithContext(rbac.WithSubject(c.Request.Context(), subject))
		}
	})
	api := router.Group("/api/v2", middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	api.GET("/runs/:id", h.Get)
	api.GET("/plans/:id", h.GetPlan)
	api.GET("/applies/:id", h.GetApply)
	api.GET("/workspaces/:id", w.GetByID)

	for _, key := range []string{"", "organization", "project"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runs/"+run.ID+"?include=workspace,plan,apply", nil)
		req.Header.Set("X-Test-User", f.outsider.ID.String())
		req.Header.Set("X-Test-Key", key)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		require.NotContains(t, rec.Body.String(), "included")
	}

	callers := []struct {
		name, key string
		user      uuid.UUID
		workspace bool
		fullPlan  bool
	}{
		{name: "full state", user: f.owner.ID, workspace: true, fullPlan: true},
		{name: "workspace and run", user: reader("read"), workspace: true},
		{name: "run only", user: reader("custom")},
		{name: "organization key", user: f.owner.ID, key: "organization", workspace: true, fullPlan: true},
		{name: "project key", user: f.owner.ID, key: "project", workspace: true, fullPlan: true},
	}
	for _, protected := range []string{"false", "true"} {
		t.Run("protected="+protected, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", protected)
			for _, caller := range callers {
				t.Run(caller.name, func(t *testing.T) {
					read := func(path string, status int) *httptest.ResponseRecorder {
						t.Helper()
						req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2"+path, nil)
						req.Header.Set("X-Test-User", caller.user.String())
						req.Header.Set("X-Test-Key", caller.key)
						rec := httptest.NewRecorder()
						router.ServeHTTP(rec, req)
						require.Equal(t, status, rec.Code, rec.Body.String())
						return rec
					}
					var credential logtoken.Credential
					if caller.key == "" {
						credential.BrowserSessionID = credentialID
					} else {
						credential.APIKeyID = credentialID
					}
					standalone := map[string]runIncludeResource{}
					for name, path := range map[string]string{
						"plan": "/plans/" + run.ID, "apply": "/applies/" + run.ID, "workspace": "/workspaces/" + ws.ID,
					} {
						if name == "workspace" && !caller.workspace {
							read(path, http.StatusForbidden)
							continue
						}
						var doc struct{ Data runIncludeResource }
						require.NoError(t, json.Unmarshal(read(path, http.StatusOK).Body.Bytes(), &doc))
						checkIncludeLogURL(t, &doc.Data, name, run.ID, credential)
						standalone[name] = doc.Data
					}
					for _, include := range []string{"plan", "workspace", "apply", "workspace,plan,apply,task_stages,unknown,plan"} {
						t.Run(include, func(t *testing.T) {
							rec := read("/runs/"+run.ID+"?include="+include, http.StatusOK)
							var doc struct {
								Data     struct{ Relationships map[string]json.RawMessage }
								Included []runIncludeResource
							}
							require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
							check := map[string]string{"plans": "plan", "applies": "apply", "workspaces": "workspace", "task-stages": "task_stages"}
							seen := map[string]bool{}
							for _, resource := range doc.Included {
								name := check[resource.Type]
								require.Contains(t, strings.Split(include, ","), name)
								require.False(t, seen[name])
								seen[name] = true
								if name == "task_stages" {
									require.Equal(t, stage.ID, resource.ID)
									continue
								}
								checkIncludeLogURL(t, &resource, name, run.ID, credential)
								require.Equal(t, standalone[name], resource)
							}
							for name, linkage := range map[string]jsonapi.ResourceID{
								"plan": {ID: run.ID, Type: "plans"}, "apply": {ID: run.ID, Type: "applies"}, "workspace": {ID: ws.ID, Type: "workspaces"},
							} {
								var relationship jsonapi.Relationship
								require.NoError(t, json.Unmarshal(doc.Data.Relationships[name], &relationship))
								require.Equal(t, &linkage, relationship.Data)
								require.Equal(t, strings.Contains(include, name) && (name != "workspace" || caller.workspace), seen[name])
							}
							require.Equal(t, strings.Contains(include, "task_stages"), seen["task_stages"])
							if seen["plan"] || seen["apply"] {
								require.Equal(t, "private, no-store", rec.Header().Get("Cache-Control"))
							}
							if seen["plan"] {
								require.Equal(t, caller.fullPlan && protected == "false", strings.Contains(rec.Body.String(), "private-plan-value"))
							}
							var decoded tfe.Run
							require.NoError(t, tfejsonapi.UnmarshalPayload(bytes.NewReader(rec.Body.Bytes()), &decoded))
							require.True(t, decoded.SavePlan)
							if seen["plan"] {
								require.NotNil(t, decoded.Plan)
								require.Equal(t, tfe.PlanFinished, decoded.Plan.Status)
								require.True(t, decoded.Plan.HasChanges)
							}
							if seen["workspace"] {
								require.NotNil(t, decoded.Workspace)
								require.Equal(t, ws.Name, decoded.Workspace.Name)
								require.Equal(t, ws.Locked, decoded.Workspace.Locked)
								require.True(t, decoded.Workspace.StructuredRunOutputEnabled)
							}
						})
					}
				})
			}
		})
	}
}

func checkIncludeLogURL(t *testing.T, resource *runIncludeResource, phase, runID string, credential logtoken.Credential) {
	t.Helper()
	if phase != "plan" && phase != "apply" {
		return
	}
	link, ok := resource.Attributes["log-read-url"].(string)
	require.True(t, ok)
	base := "http://example.com/api/v2/runs/" + runID + "/logs/" + phase + "/"
	token, ok := strings.CutPrefix(link, base)
	require.True(t, ok)
	now := time.Now()
	got, valid, err := logtoken.VerifyWithRun(token, runID, now.Add(logtoken.TTL-time.Minute), nil)
	require.NoError(t, err)
	require.True(t, valid)
	require.Equal(t, credential, got)
	_, valid = logtoken.Verify(token, "run-other")
	require.False(t, valid)
	_, valid, err = logtoken.VerifyWithRun(token, runID, now.Add(logtoken.TTL+time.Minute), nil)
	require.NoError(t, err)
	require.False(t, valid)
	delete(resource.Attributes, "log-read-url")
}
