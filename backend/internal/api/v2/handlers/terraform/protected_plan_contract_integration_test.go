// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

func TestProtectedPlanContractServesOnlyExactAuthorizedBytes(t *testing.T) {
	db := testschema.Throwaway(t, "sw_private_plan_", &gorm.Config{})
	org := models.Organization{ID: uuid.New(), Name: "protected-fixture"}
	project := models.Project{ID: uuid.New(), Name: "Fixture", OrganizationID: org.ID}
	workspace := models.Workspace{ProjectID: project.ID, Name: "protected"}
	for _, model := range []any{&org, &project, &workspace} {
		if err := db.Create(model).Error; err != nil {
			t.Fatal(err)
		}
	}
	cryptoSvc := legacy.Keyring(t)
	value := legacy.Values(t)["private plan JSON"]
	original := value.Plaintext
	var normalized models.PlanOutput
	if err := json.Unmarshal([]byte(original), &normalized); err != nil {
		t.Fatal(err)
	}
	normalized[models.PlanOutputGeneratedTFCEnvironmentKey] = map[string]any{"TF_VAR_fixture": "apply-environment-canary"}
	sum := sha256.Sum256([]byte(original))
	run := models.Run{
		WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPreApplyRunning,
		PlanOutput: normalized, PlanJSONDigest: hex.EncodeToString(sum[:]),
	}
	if err := db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	store := storagetest.NewMemory()
	sealed := []byte(value.Ciphertext)
	if err := store.Put(t.Context(), models.RunPrivatePlanJSONKey(run.ID, run.PlanJSONDigest), sealed); err != nil {
		t.Fatal(err)
	}
	createReader := func(name, state string) models.User {
		t.Helper()
		access, runs := "custom", "read"
		user := models.User{ID: uuid.New(), ZitadelSubject: name, Email: name + "@test.example"}
		team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: name}
		for _, row := range []any{
			&user, &team, &models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID},
			&models.TeamMember{TeamID: team.ID, UserID: user.ID}, &models.TeamProjectAccess{
				TeamID: team.ID, ProjectID: project.ID,
				Access: &access, WorkspaceStateVersions: &state, WorkspaceRuns: &runs,
			},
		} {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
		return user
	}
	ordinary, full := createReader("outputs-only", "read-outputs"), createReader("full-state", "read")
	authService := auth.NewService(repository.NewUserRepository(db))
	orgRepo := repository.NewOrganizationRepository(db)
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	tasks := repository.NewRunTaskRepository(db)
	h := &RunHandlerV2{
		runRepo: repository.NewRunRepository(db), workspaceRepo: repository.NewWorkspaceRepository(db),
		authService: authService, rbacService: rbacService, orgRepo: orgRepo, storageClient: store, cryptoSvc: cryptoSvc,
		taskPlanRepo: tasks, taskResultRepo: repository.NewTaskResultRepository(db), taskStageRepo: repository.NewTaskStageRepository(db),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		id, _ := uuid.Parse(c.GetHeader("X-Fixture-User"))
		c.Set("user_id", id)
		c.Next()
	})
	router.GET("/api/v2/plans/:id", h.GetPlan)
	router.GET("/api/v2/plans/:id/json-output", TaskTokenGate(MatchTaskPlan, h.GetPlanJSONOutput), h.GetPlanJSONOutput)
	router.PATCH("/api/v2/task-results/:id/callback", h.TaskResultCallback)
	request := func(t *testing.T, user models.User, method, path, tok, payload string, code int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.Header.Set("X-Fixture-User", user.ID.String())
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		reply := httptest.NewRecorder()
		router.ServeHTTP(reply, req)
		if reply.Code != code {
			t.Fatalf("%s %s returned %d, want %d (%s)", method, path, reply.Code, code, reply.Body.String())
		}
		return reply
	}
	plan := "/api/v2/plans/" + run.ID
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "false")
	legacy := request(t, full, http.MethodGet, plan, "", "", http.StatusOK)
	if strings.Contains(legacy.Body.String(), "stackweaver-protected-plan-v1") || !strings.Contains(legacy.Body.String(), "secret-value-canary") {
		t.Fatal("the plan with its values changed for a full-state reader")
	}
	if strings.Contains(legacy.Body.String(), models.PlanOutputGeneratedTFCEnvironmentKey) {
		t.Fatal("the plan response exposed the generated apply environment")
	}
	if raw := request(t, full, http.MethodGet, plan+"/json-output", "", "", http.StatusOK); !strings.Contains(raw.Body.String(), "secret-value-canary") {
		t.Fatal("a full-state reader did not receive the plan JSON")
	}
	// Plan values need full-state read whether protected delivery is on or off. A run reader
	// without it gets the plan's structure, marked as the protected delivery marks it, so the
	// browser renders it the same way.
	runReader := request(t, ordinary, http.MethodGet, plan, "", "", http.StatusOK)
	if body := runReader.Body.String(); strings.Contains(body, "canary") || !strings.Contains(body, "terraform_data.fixture[…]") ||
		!strings.Contains(body, "stackweaver-protected-plan-v1") || !strings.Contains(body, `"can-read-full-plan":false`) {
		t.Fatalf("a run reader's plan: %s", body)
	}
	request(t, ordinary, http.MethodGet, plan+"/json-output", "", "", http.StatusForbidden)
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	public := request(t, ordinary, http.MethodGet, plan, "", "", http.StatusOK)
	if strings.Contains(public.Body.String(), "canary") || !strings.Contains(public.Body.String(), "terraform_data.fixture[…]") ||
		!strings.Contains(public.Body.String(), "stackweaver-protected-plan-v1") || public.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("wrong structural plan response: %s", public.Body.String())
	}
	request(t, ordinary, http.MethodGet, plan+"/json-output", "", "", http.StatusForbidden)
	if raw := request(t, full, http.MethodGet, plan+"/json-output", "", "", http.StatusOK); raw.Body.String() != original {
		t.Fatal("the full-state reader did not receive the exact original bytes")
	}
	// What a run task may read follows its own setting and approval, with protected delivery on or off.
	configuration := models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	if err := db.Create(&configuration).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&run).Update("configuration_version_id", configuration.ID).Error; err != nil {
		t.Fatal(err)
	}
	configRepo := repository.NewConfigurationVersionRepository(db)
	configHandler := &ConfigurationVersionHandlerV2{configVersionRepo: configRepo, storageClient: store}
	archivePath := "/api/v2/configuration-versions/" + configuration.ID + "/download"
	const archive = "configuration fixture"
	if err := store.Put(t.Context(), configuration.TarballKey(), []byte(archive)); err != nil {
		t.Fatal(err)
	}
	router.GET("/api/v2/configuration-versions/:id/download",
		TaskTokenGate(h.MatchTaskConfigurationVersion(h.runRepo, configRepo), configHandler.DownloadConfigurationVersion))

	stage := models.TaskStage{RunID: run.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusRunning}
	if err := db.Create(&stage).Error; err != nil {
		t.Fatal(err)
	}
	oldKeys := taskTokenKeys
	SetTaskTokenSecret([]byte("fixture-only-task-signature-key"))
	t.Cleanup(func() { SetTaskTokenSigningKeys(oldKeys) })
	makeResult := func(t *testing.T, requirement, endpoint string) (models.TaskResult, TaskPlanTokenClaims) {
		t.Helper()
		task := models.RunTask{
			OrganizationID: org.ID, Name: requirement + "-" + uuid.NewString()[:8], URL: endpoint, Enabled: true,
			GlobalEnabled: true, GlobalStages: models.StringArray{models.TaskStagePreApply}, GlobalEnforcementLevel: models.TaskEnforcementMandatory,
		}
		if err := tasks.Create(&task); err != nil {
			t.Fatal(err)
		}
		if err := tasks.SetPlanData(t.Context(), task.ID, org.ID, requirement); err != nil {
			t.Fatal(err)
		}
		grant, err := tasks.SetPlanAccess(t.Context(), workspace.ID, task.ID, org.ID, full.ID, requirement == models.TaskPlanFull)
		if err != nil {
			t.Fatal(err)
		}
		result := models.TaskResult{
			TaskStageID: stage.ID, TaskID: &task.ID, TaskName: task.Name, TaskURL: task.URL,
			PlanData: requirement, PlanAssociation: grant.Association, DestinationRev: grant.DestinationRevision,
			EnforcementLevel: models.TaskEnforcementMandatory, Status: models.TaskResultStatusPending,
		}
		if err := db.Create(&result).Error; err != nil {
			t.Fatal(err)
		}
		claims := TaskPlanTokenClaims{ResultID: result.ID, RunID: run.ID, StageID: stage.ID, WorkspaceID: workspace.ID, Purpose: requirement, PlanSHA256: run.PlanJSONDigest}
		if requirement == models.TaskPlanFull {
			claims.GrantRevision, claims.DestinationRevision = grant.Revision, grant.DestinationRevision
		}
		return result, claims
	}
	t.Run("task output reads", func(t *testing.T) {
		router.GET("/api/v2/task-results/:id", h.GetTaskResult)
		router.GET("/api/v2/task-results/:id/outcomes", h.ListTaskResultOutcomes)
		router.GET("/api/v2/task-result-outcomes/:id", h.GetTaskResultOutcome)
		router.GET("/api/v2/task-stages/:id", h.GetTaskStage)
		result, _ := makeResult(t, models.TaskPlanStructure, "https://task-output.example/plan")
		const message, description = "task-message-canary", "task-outcome-canary"
		if err := db.Model(&result).Update("message", message).Error; err != nil {
			t.Fatal(err)
		}
		outcome := models.TaskResultOutcome{TaskResultID: result.ID, OutcomeID: "fixture", Description: description}
		if err := db.Create(&outcome).Error; err != nil {
			t.Fatal(err)
		}
		resultURL := "/api/v2/task-results/" + result.ID
		for _, tc := range []struct{ path, canary string }{
			{resultURL, message},
			{resultURL + "/outcomes", description},
			{"/api/v2/task-result-outcomes/" + outcome.ID, description},
			{"/api/v2/task-stages/" + stage.ID + "?include=task_results", message},
		} {
			for _, delivery := range []string{"true", "false"} {
				t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", delivery)
				for _, user := range []models.User{ordinary, full} {
					res := request(t, user, http.MethodGet, tc.path, "", "", http.StatusOK)
					if got, want := strings.Contains(res.Body.String(), tc.canary), user.ID == full.ID || delivery == "false"; got != want {
						t.Errorf("%s as %s with delivery %s: contains %q = %v, want %v", tc.path, user.ZitadelSubject, delivery, tc.canary, got, want)
					}
					if delivery == "true" && res.Header().Get("Cache-Control") != "private, no-store" {
						t.Errorf("%s has Cache-Control %q", tc.path, res.Header().Get("Cache-Control"))
					}
				}
			}
		}
	})
	for _, protected := range []string{"false", "true"} {
		t.Run("protected delivery "+protected, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", protected)
			// The previous round's refused task settled the stage. Both results exist before either
			// answers, so the first answer does not settle it again.
			if err := db.Where("task_stage_id = ?", stage.ID).Delete(&models.TaskResult{}).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Model(&stage).Update("status", models.TaskStageStatusRunning).Error; err != nil {
				t.Fatal(err)
			}
			structured, structure := makeResult(t, models.TaskPlanStructure, "https://structures.example/plan")
			result, private := makeResult(t, models.TaskPlanFull, "https://approved.example/plan")
			if projection := request(t, models.User{}, http.MethodGet, plan+"/json-output", MintTaskPlanToken(structure), "", http.StatusOK); strings.Contains(projection.Body.String(), "canary") || !strings.Contains(projection.Body.String(), "terraform_data.fixture") {
				t.Error("expected the plan structure")
			}
			request(t, models.User{}, http.MethodGet, archivePath, MintTaskPlanToken(structure), "", http.StatusUnauthorized)
			if raw := request(t, models.User{}, http.MethodGet, plan+"/json-output", MintTaskPlanToken(private), "", http.StatusOK); raw.Body.String() != original {
				t.Error("expected the exact plan for approved full access")
			}
			if raw := request(t, models.User{}, http.MethodGet, archivePath, MintTaskPlanToken(private), "", http.StatusOK); raw.Body.String() != archive {
				t.Error("expected the configuration archive for approved full access")
			}
			for _, download := range []struct {
				name string
				path string
				read int
			}{
				{"plan approval", plan + "/json-output", 1},
				{"exact plan approval", plan + "/json-output", 2},
				{"archive approval", archivePath, 1},
			} {
				t.Run(download.name, func(t *testing.T) {
					reads := 0
					if err := db.Callback().Query().After("gorm:query").Register("fixture:download", func(tx *gorm.DB) {
						if tx.Statement.Table == "task_plan_grants" {
							if reads++; reads == download.read {
								_ = tx.AddError(errors.New("connection lost"))
							}
						}
					}); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := db.Callback().Query().Remove("fixture:download"); err != nil {
							t.Error(err)
						}
					})
					token := MintTaskPlanToken(private)
					request(t, models.User{}, http.MethodGet, download.path, token, "", http.StatusServiceUnavailable)
					request(t, models.User{}, http.MethodGet, download.path, token, "", http.StatusOK)
				})
			}
			t.Run("task result lookup retry", func(t *testing.T) {
				missing := structure
				missing.ResultID = "taskrs-" + uuid.NewString()
				const update = `{"data":{"type":"task-results","attributes":{"status":"running"}}}`
				request(t, models.User{}, http.MethodPatch, "/api/v2/task-results/"+missing.ResultID+"/callback",
					MintTaskPlanToken(missing), update, http.StatusNotFound)

				interrupt := true
				if err := db.Callback().Query().Before("gorm:query").Register("fixture:result-lookup", func(tx *gorm.DB) {
					if tx.Statement.Table == "task_results" && interrupt {
						interrupt = false
						_ = tx.AddError(errors.New("task result lookup unavailable"))
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := db.Callback().Query().Remove("fixture:result-lookup"); err != nil {
						t.Error(err)
					}
				})

				path := "/api/v2/task-results/" + structured.ID + "/callback"
				token := MintTaskPlanToken(structure)
				request(t, models.User{}, http.MethodPatch, path, token, update, http.StatusServiceUnavailable)
				if stored, err := h.taskResultRepo.GetByID(structured.ID); err != nil || stored.Status != models.TaskResultStatusPending {
					t.Fatalf("task result after a temporary error: %+v, want pending (%v)", stored, err)
				}
				request(t, models.User{}, http.MethodPatch, path, token, update, http.StatusOK)
				if stored, err := h.taskResultRepo.GetByID(structured.ID); err != nil || stored.Status != models.TaskResultStatusRunning {
					t.Fatalf("task result after retry: %+v, want running (%v)", stored, err)
				}
			})
			t.Run("approval lookup retry", func(t *testing.T) {
				// The callback can be retried after a temporary error reading the approval.
				faults := 0
				if err := db.Callback().Query().After("gorm:query").Register("fixture:fault", func(tx *gorm.DB) {
					if tx.Statement.Table == "task_plan_grants" {
						if faults++; faults == 2 { // the first read locks the approval, the second checks it
							_ = tx.AddError(errors.New("connection lost"))
						}
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := db.Callback().Query().Remove("fixture:fault"); err != nil {
						t.Error(err)
					}
				})
				path := "/api/v2/task-results/" + result.ID + "/callback"
				token := MintTaskPlanToken(private)
				const update = `{"data":{"type":"task-results","attributes":{"status":"running"}}}`
				request(t, models.User{}, http.MethodPatch, path, token, update, http.StatusServiceUnavailable)
				if stored, err := h.taskResultRepo.GetByID(result.ID); err != nil || stored.Status != models.TaskResultStatusPending {
					t.Fatalf("task result after a temporary error: %+v, want pending (%v)", stored, err)
				}
				request(t, models.User{}, http.MethodPatch, path, token, update, http.StatusOK)
			})
			t.Run("default structure", func(t *testing.T) {
				if err := db.Model(&structured).Update("plan_data", "").Error; err != nil {
					t.Fatal(err)
				}
				projection := request(t, models.User{}, http.MethodGet, plan+"/json-output", MintTaskPlanToken(structure), "", http.StatusOK)
				if strings.Contains(projection.Body.String(), "canary") {
					t.Error("the default setting should return the plan structure")
				}
				request(t, models.User{}, http.MethodPatch, "/api/v2/task-results/"+structured.ID+"/callback", MintTaskPlanToken(structure),
					`{"data":{"type":"task-results","attributes":{"status":"passed"}}}`, http.StatusOK)
			})
			if _, err := tasks.SetPlanAccess(t.Context(), workspace.ID, *result.TaskID, org.ID, full.ID, false); err != nil {
				t.Fatal(err)
			}
			request(t, models.User{}, http.MethodGet, plan+"/json-output", MintTaskPlanToken(private), "", http.StatusForbidden)
			request(t, models.User{}, http.MethodGet, archivePath, MintTaskPlanToken(private), "", http.StatusUnauthorized)
			t.Run("callback logs stage finalization errors", func(t *testing.T) {
				var logs bytes.Buffer
				logger.InitWithOptions(logger.Options{Output: &logs})
				t.Cleanup(func() { logger.Init("") })
				if err := db.Callback().Update().Before("gorm:update").Register("fixture:finalization", func(tx *gorm.DB) {
					if tx.Statement.Table == "task_stages" {
						_ = tx.AddError(errors.New("stage write unavailable"))
					}
				}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := db.Callback().Update().Remove("fixture:finalization"); err != nil {
						t.Error(err)
					}
				})
				request(t, models.User{}, http.MethodPatch, "/api/v2/task-results/"+result.ID+"/callback", MintTaskPlanToken(private),
					`{"data":{"type":"task-results","attributes":{"status":"passed","message":"callback-canary"}}}`, http.StatusForbidden)
				if !strings.Contains(logs.String(), stage.ID) || !strings.Contains(logs.String(), "stage write unavailable") {
					t.Error("expected stage ID and finalization error in the callback log")
				}
			})
			stored, err := h.taskResultRepo.GetByID(result.ID)
			if err != nil || stored.Status != models.TaskResultStatusUnreachable || strings.Contains(stored.Message, "canary") {
				t.Fatalf("a revoked private grant changed the mandatory result: %+v, %v", stored, err)
			}
		})
	}
}
