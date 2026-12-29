// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestRunRead_OptionsUseFullPlanPermissionAndNeverReturnValues(t *testing.T) {
	f := setupRunAuthzFixture(t)
	var ws models.Workspace
	if err := f.db.Preload("Project").Take(&ws, "id = ?", f.workspaceID).Error; err != nil {
		t.Fatal(err)
	}
	orgID := ws.Project.OrganizationID
	team := &models.Team{ID: uuid.New(), OrganizationID: orgID, Name: "options-read"}
	read, outputs := "read", "read-outputs"
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgID, UserID: f.outsider.ID}
	for _, row := range []any{
		team, member,
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.outsider.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: ws.ID, Access: &read, StateVersions: &outputs},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	orgs := repository.NewOrganizationRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), orgs, projects, teams)
	f.handler.authService.SetAPIKeyService(keys)
	ownerKey, owner, err := keys.CreateUserToken(f.owner.ID, "options-read-owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	memberKey, memberToken, err := keys.CreateUserToken(f.outsider.ID, "options-read-member", nil)
	if err != nil {
		t.Fatal(err)
	}
	teamKey, teamToken, err := keys.CreateTeamToken(f.owner.ID, team.ID, orgID, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, key := range []*models.APIKey{ownerKey, memberKey, teamKey} {
			if err := f.db.Delete(key).Error; err != nil {
				t.Error(err)
			}
		}
	})
	previousSecret := taskTokenSecret
	SetTaskTokenSecret([]byte("run-options-fixture-key"))
	t.Cleanup(func() { SetTaskTokenSecret(previousSecret) })
	task := MintTaskPlanToken(TaskPlanTokenClaims{
		ResultID: "taskrs-fixture", RunID: f.runID, StageID: "ts-fixture", WorkspaceID: f.workspaceID, Purpose: "callback",
	})
	if _, _, ok := verifyTaskResultToken(task); !ok {
		t.Fatal("minting a usable task token")
	}

	workspaces := NewWorkspaceHandlerV2(f.handler.workspaceRepo, projects, orgs, nil, teams, nil,
		f.handler.runRepo, f.handler.authService, nil, f.handler.rbacService, nil, f.db)
	router := gin.New()
	api := router.Group("/api/v2", middleware.AuthMiddleware(f.handler.authService), middleware.OrgResolutionWall(f.handler.orgResolver))
	api.GET("/runs/:id", f.handler.Get)
	api.GET("/workspaces/:id/runs", f.handler.ListByWorkspace)
	api.GET("/organizations/:name/runs", f.handler.ListByOrganization)
	api.GET("/organizations/:name/runs/queue", f.handler.GetQueue)
	api.GET("/organizations/:name/workspaces", workspaces.ListByOrganization)
	api.GET("/organizations/:name/workspaces/:workspace_name", workspaces.GetByOrganizationAndName)
	api.GET("/workspaces/:id", workspaces.GetByID)

	get := func(path, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2"+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	detail := "/runs/" + f.runID
	plain := get(detail, owner)
	var doc struct {
		Data struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(plain.Body.Bytes(), &doc); err != nil || plain.Code != http.StatusOK {
		t.Fatalf("reading default run: %d (%s), %v", plain.Code, plain.Body, err)
	}
	for name, want := range map[string]string{"target-addrs": "null", "replace-addrs": "null", "refresh": "true", "refresh-only": "false", "variables": "[]"} {
		if got := string(doc.Data.Attributes[name]); got != want {
			t.Errorf("default %s = %s, want %s", name, got, want)
		}
	}

	const canary = "run-value-readback-canary"
	targets := []string{`terraform_data.item["blue"]`, `terraform_data.item["green"]`}
	run := models.Run{ID: f.runID, Status: models.RunStatusPending, TargetAddrs: targets, ReplaceAddrs: []string{`terraform_data.other["blue"]`}, SkipRefresh: true}
	if err := f.db.Model(&run).Select("status", "target_addrs", "replace_addrs", "skip_refresh").Updates(&run).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.RunVariable{RunID: run.ID, Key: "credential", SealedValue: canary}).Error; err != nil {
		t.Fatal(err)
	}
	projected := "terraform_data.item[\u2026]"
	for _, tt := range []struct {
		who      string
		token    string
		targets  []string
		replaced []string
		redacted bool
	}{
		{"owner", owner, targets, run.ReplaceAddrs, false},
		{"member with run read", memberToken, []string{projected, projected}, []string{"terraform_data.other[\u2026]"}, true},
		{"team token", teamToken, []string{projected, projected}, []string{"terraform_data.other[\u2026]"}, true},
	} {
		t.Run(tt.who, func(t *testing.T) {
			rec := get(detail+"?include=workspace,plan,configuration-version", tt.token)
			var decoded tfe.Run
			if err := tfejsonapi.UnmarshalPayload(bytes.NewReader(rec.Body.Bytes()), &decoded); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("decoding go-tfe run: %d (%s), %v", rec.Code, rec.Body, err)
			}
			if !slices.Equal(decoded.TargetAddrs, tt.targets) || !slices.Equal(decoded.ReplaceAddrs, tt.replaced) || decoded.Refresh || decoded.RefreshOnly {
				t.Errorf("decoded options = %+v, want the caller's addresses and refresh off", decoded)
			}
			if len(decoded.Variables) != 1 || decoded.Variables[0].Key != "credential" || decoded.Variables[0].Value != "" {
				t.Error("the run did not return just the variable key and an empty value")
			}
			if got := strings.Contains(rec.Body.String(), `"addresses-redacted":true`); got != tt.redacted {
				t.Errorf("addresses-redacted = %t, want %t", got, tt.redacted)
			}
			if strings.Contains(rec.Body.String(), canary) {
				t.Error("run detail contains the value canary")
			}
		})
	}
	for _, tt := range []struct {
		path    string
		include string
	}{
		{"/workspaces/" + ws.ID + "/runs", "workspace,plan,configuration-version"},
		{"/organizations/" + f.orgName + "/runs", "workspace,plan,configuration-version"},
		{"/organizations/" + f.orgName + "/runs/queue", "workspace,plan,configuration-version"},
		{"/organizations/" + f.orgName + "/workspaces", "current-run,effective_tag_bindings,current_assessment_result"},
		{"/organizations/" + f.orgName + "/workspaces/" + ws.Name, "current-run,effective_tag_bindings,current_assessment_result,outputs"},
		{"/workspaces/" + ws.ID, "current-run,effective_tag_bindings,current_assessment_result,outputs"},
	} {
		for _, token := range []string{owner, memberToken, teamToken, task} {
			rec := get(tt.path+"?include="+tt.include, token)
			if token == task {
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("%s accepts a run-task token: status %d", tt.path, rec.Code)
				}
			} else if rec.Code != http.StatusOK {
				t.Errorf("%s = %d (%s)", tt.path, rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), canary) || strings.Contains(rec.Body.String(), `"variables":`) {
				t.Errorf("%s includes run variables", tt.path)
			}
			if token != task && (strings.HasSuffix(tt.path, "/runs") || strings.HasSuffix(tt.path, "/queue")) &&
				!strings.Contains(rec.Body.String(), `"id":"`+run.ID+`"`) {
				t.Errorf("%s did not return the option-bearing run", tt.path)
			}
			if strings.HasSuffix(tt.path, "/workspaces") && token != task {
				type includedResource struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				}
				var response struct {
					Included []includedResource `json:"included"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(response.Included, func(resource includedResource) bool { return resource.Type == "runs" && resource.ID == run.ID }) {
					t.Error("the workspace list did not sideload the run")
				}
			}
		}
	}
	if rec := get(detail+"?include=workspace,plan,configuration-version", task); rec.Code != http.StatusUnauthorized ||
		strings.Contains(rec.Body.String(), canary) || strings.Contains(rec.Body.String(), `"variables":`) {
		t.Error("the run read accepted the task token or disclosed variables")
	}
}

func TestRunCreate_RunVariableDoesNotEnterTheAuditLog(t *testing.T) {
	f := setupRunCreateScope(t)
	canary := "run-audit-" + uuid.NewString()
	valid := f.postRunBody(t, f.runDocument(`{"variables":[{"key":"input","value":"\"`+canary+`\""}]}`))
	run := requireCreatedOptionRun(t, f, valid)
	if strings.Contains(valid.Body.String(), canary) {
		t.Error("run create response contains the value canary")
	}
	invalid := f.postRunBody(t, f.runDocument(`{"variables":[{"key":"input","value":"[`+canary+`"}]}`))
	if invalid.Code != http.StatusUnprocessableEntity || strings.Contains(invalid.Body.String(), canary) {
		t.Error("invalid run input did not receive a value-free 422")
	}
	var auditRows []models.AuditLog
	if err := f.db.Where("organization_id = ? OR user_id = ? OR resource_id = ?", f.orgA, f.ownerID, run.ID).Find(&auditRows).Error; err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(auditRows)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(canary)) {
		t.Error("audit rows contain the value canary")
	}
}
