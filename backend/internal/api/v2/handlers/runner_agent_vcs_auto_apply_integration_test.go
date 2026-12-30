// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	terraform "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestRunnerCompletion_VCSAPIAutoApply(t *testing.T) {
	f := setupClaimRouteFixture(t)
	repo := repository.NewRunRepository(f.db)
	stages := repository.NewTaskStageRepository(f.db)
	api := f.vcsAutoApplyAPI(t, repo, stages)
	for _, tc := range []struct {
		name, attrs                       string
		atCreate, atCompletion, autoApply bool
		postPlan, held, lateHold, destroy bool
		want                              models.RunStatus
	}{
		{name: "explicit_false", attrs: `{"auto-apply":false}`, atCreate: true, atCompletion: true, want: models.RunStatusPlanned},
		{name: "explicit_false_after_gate", attrs: `{"auto-apply":false}`, atCreate: true, atCompletion: true, postPlan: true, want: models.RunStatusPostPlanCompleted},
		{name: "explicit_true", attrs: `{"auto-apply":true}`, autoApply: true, want: models.RunStatusApplying},
		{name: "inherited_on", attrs: `{}`, atCreate: true, atCompletion: true, autoApply: true, want: models.RunStatusApplying},
		{name: "inherited_off", attrs: `{}`, want: models.RunStatusPlanned},
		{name: "inherited_off_then_workspace_on", attrs: `{}`, atCompletion: true, want: models.RunStatusPlanned},
		{name: "inherited_on_then_workspace_off", attrs: `{}`, atCreate: true, autoApply: true, want: models.RunStatusApplying},
		{name: "explicit_true_with_recovery_hold", attrs: `{"auto-apply":true}`, autoApply: true, held: true, want: models.RunStatusPlanned},
		{name: "destroy_explicit_false", attrs: `{"is-destroy":true,"auto-apply":false}`, atCreate: true, atCompletion: true, destroy: true, want: models.RunStatusPlanned},
		{name: "destroy_explicit_true", attrs: `{"is-destroy":true,"auto-apply":true}`, autoApply: true, destroy: true, want: models.RunStatusApplying},
		{name: "recovery_hold_after_plan", attrs: `{"auto-apply":true}`, autoApply: true, postPlan: true, lateHold: true, want: models.RunStatusPostPlanRunning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := &models.Workspace{
				ProjectID: f.projectA, Name: "vcs-auto-apply-" + uuid.NewString(),
				ExecutionMode: "agent", AgentPoolID: &f.poolA, AutoApply: tc.atCreate,
				VCSConnectionID: &f.vcsConn, VCSRepository: "example/infra", VCSBranch: "main",
				AllowDestroyPlan: tc.destroy,
			}
			if err := f.db.Create(ws).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				for _, model := range []any{&models.RunnerMutationAttempt{}, &models.StateLock{}, &models.Run{}, &models.ConfigurationVersion{}} {
					if err := f.db.Where("workspace_id = ?", ws.ID).Delete(model).Error; err != nil {
						t.Error(err)
					}
				}
				if err := f.db.Delete(ws).Error; err != nil {
					t.Error(err)
				}
			})
			body := fmt.Sprintf(`{"data":{"type":"runs","attributes":%s,"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, tc.attrs, ws.ID)
			created := vcsAutoApplyRequest(t, api, http.MethodPost, "/api/v2/runs", body, http.StatusCreated)
			run, err := repo.GetByID(created.Data.ID)
			if err != nil {
				t.Fatal(err)
			}
			if run.AutoApply != tc.autoApply || created.Data.Attributes.AutoApply != tc.autoApply || run.ConfigurationVersionID == nil {
				t.Fatalf("unexpected run creation: stored auto-apply=%t, response auto-apply=%t, version=%v", run.AutoApply, created.Data.Attributes.AutoApply, run.ConfigurationVersionID)
			}
			var version models.ConfigurationVersion
			if err := f.db.Take(&version, "id = ? AND workspace_id = ?", *run.ConfigurationVersionID, ws.ID).Error; err != nil {
				t.Fatal(err)
			}
			if version.Source != "tfe-vcs" || version.Status != models.ConfigurationVersionStatusFetching {
				t.Fatalf("created configuration = %s/%s, want tfe-vcs/fetching", version.Source, version.Status)
			}
			// Stand in for a successful capture. No executor or provider runs in this test.
			if err := f.db.Model(&version).Update("status", models.ConfigurationVersionStatusUploaded).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(ws).Update("auto_apply", tc.atCompletion).Error; err != nil {
				t.Fatal(err)
			}
			id := run.ID
			route := startRouteCases[2]
			if tc.destroy {
				route = startRouteCases[5]
			}
			claim := f.expected(route)
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", claim); rec.Code != http.StatusOK {
				t.Fatalf("start: HTTP %d %s", rec.Code, rec.Body.String())
			}
			rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: 1, Phase: "plan", RunType: route.runType})
			token := decodeVCSAutoApplyResponse[runnercontract.JobToken](t, rec, http.StatusOK)
			if token.Token == "" {
				t.Fatal("empty plan token")
			}
			holdWorkspace := func() {
				// A prior unsettled attempt holds this workspace.
				prior := &models.Run{WorkspaceID: ws.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusErrored, Attempt: 1}
				if err := f.db.Create(prior).Error; err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				hold := &models.RunnerMutationAttempt{
					WorkspaceID: ws.ID, RunID: prior.ID, Attempt: 1, OrganizationID: f.orgA, AgentPoolID: f.poolA,
					LauncherID: f.runnerA1.ID, PlacementKind: "docker", PlacementIdentity: "synthetic-hold",
					InputStateAbsent: true, PlanDigest: make([]byte, 32), PublicationProfile: "standard",
					ReportingCredentialID: uuid.New(), AuthorizedAt: now, ExecutionDeadline: now.Add(time.Hour), ReportDeadline: now.Add(2 * time.Hour),
				}
				if err := f.db.Create(hold).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.held {
				holdWorkspace()
			}
			var stage *models.TaskStage
			if tc.postPlan {
				stage = &models.TaskStage{RunID: id, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusRunning}
				if err := f.db.Create(stage).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := f.db.Delete(stage).Error; err != nil {
						t.Error(err)
					}
				})
			}
			done := runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "plan",
				HasChanges: true, ResourceAdditions: 1,
			}
			if tc.destroy {
				done.ResourceAdditions, done.ResourceDestructions = 0, 1
			}
			if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", done); rec.Code != http.StatusOK {
				t.Fatalf("complete: HTTP %d %s", rec.Code, rec.Body.String())
			}
			path := "/api/v2/runs/" + id
			if stage != nil {
				waiting := vcsAutoApplyRequest(t, api, http.MethodGet, path, "", http.StatusOK).Data.Attributes
				if waiting.Status != models.RunStatusPostPlanRunning || waiting.Actions.Confirmable {
					t.Fatalf("during the stage: status=%s, confirmable=%t", waiting.Status, waiting.Actions.Confirmable)
				}
				if tc.lateHold {
					holdWorkspace()
				}
				err := runtask.NewEngine(repo, stages).FinalizeStage(stage)
				if tc.lateHold {
					if !errors.Is(err, repository.ErrStateRecoveryPending) {
						t.Fatalf("finalizing with a recovery hold: %v, want the recovery conflict", err)
					}
					stored, err := stages.GetByID(stage.ID)
					if err != nil || stored.Status != models.TaskStageStatusRunning {
						t.Fatalf("reading the stage after refusal: %v, %v", stored, err)
					}
					offered, err := repository.ReserveFromPool(f.db, f.runnerA1.ID, f.poolA, 1, repository.RunnerEngines{Tofu: true})
					if err != nil || len(offered) != 0 {
						t.Fatalf("reserving an apply with a recovery hold: %d offers, %v", len(offered), err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			got := vcsAutoApplyRequest(t, api, http.MethodGet, path, "", http.StatusOK).Data.Attributes
			wantConfirmable := tc.want == models.RunStatusPlanned || tc.want == models.RunStatusPostPlanCompleted
			if got.Status != tc.want || got.Actions.Confirmable != wantConfirmable || got.AutoApply != tc.autoApply {
				t.Fatalf("completed plan: status=%s, confirmable=%t, auto-apply=%t, want %s, %t, %t",
					got.Status, got.Actions.Confirmable, got.AutoApply, tc.want, wantConfirmable, tc.autoApply)
			}
			if tc.name == "explicit_false" || tc.name == "explicit_false_after_gate" || (tc.destroy && !tc.autoApply) {
				confirmed := vcsAutoApplyRequest(t, api, http.MethodPost, path+"/actions/apply", "", http.StatusAccepted).Data.Attributes
				if confirmed.Status != models.RunStatusApplying || confirmed.Actions.Confirmable || confirmed.AutoApply {
					t.Errorf("manual confirmation: status=%s, confirmable=%t, auto-apply=%t",
						confirmed.Status, confirmed.Actions.Confirmable, confirmed.AutoApply)
				}
			}
		})
	}
}

func (f *claimRouteFixture) vcsAutoApplyAPI(t *testing.T, runs *repository.RunRepository, stages *repository.TaskStageRepository) *gin.Engine {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "vcs-auto-apply-" + uuid.NewString(), Email: uuid.NewString() + "@example.invalid"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "vcs-auto-apply"}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: user.ID}
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID}
	access := &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: f.projectA, Access: new("admin")}
	for _, row := range []any{user, team, member, teamMember, access} {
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
	runsAPI := terraform.NewRunHandlerV2(
		runs, repository.NewWorkspaceRepository(f.db), orgs, auth.NewService(repository.NewUserRepository(f.db)),
		nil, repository.NewConfigurationVersionRepository(f.db), repository.NewVCSConnectionRepository(f.db), nil, nil, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
		nil, nil, nil, stages, nil, middleware.NewDBOrgResolver(f.db),
	)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", user.ID)
		c.Next()
	})
	router.POST("/api/v2/runs", runsAPI.Create)
	router.GET("/api/v2/runs/:id", runsAPI.Get)
	router.POST("/api/v2/runs/:id/actions/apply", runsAPI.Apply)
	return router
}

type vcsAutoApplyRunDocument struct {
	Data struct {
		ID         string `json:"id"`
		Attributes struct {
			Status    models.RunStatus `json:"status"`
			AutoApply bool             `json:"auto-apply"`
			Actions   struct {
				Confirmable bool `json:"is-confirmable"`
			} `json:"actions"`
		} `json:"attributes"`
	} `json:"data"`
}

func vcsAutoApplyRequest(t *testing.T, router *gin.Engine, method, path, body string, status int) vcsAutoApplyRunDocument {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return decodeVCSAutoApplyResponse[vcsAutoApplyRunDocument](t, rec, status)
}

func decodeVCSAutoApplyResponse[T any](t *testing.T, rec *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("HTTP %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var result T
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}
