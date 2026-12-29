// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/storage"
)

type requiredInputStore struct {
	storage.Client
	getError    error
	listError   error
	streamError error
	read        func(context.Context, string) ([]byte, error)
}

func (s *requiredInputStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.read != nil {
		return s.read(ctx, key)
	}
	if s.getError != nil {
		return nil, s.getError
	}
	return s.Client.Get(ctx, key)
}

func (s *requiredInputStore) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	if s.listError != nil {
		return nil, s.listError
	}
	return s.Client.List(ctx, prefix)
}

func TestRequiredInputs_FailBeforeArtifactsSuccess(t *testing.T) {
	for _, name := range []string{"configuration_storage", "configuration_missing", "configuration_blob_missing", "configuration_unavailable", "state_storage", "state_missing", "state_blob_missing", "state_decryption", "state_blob_decryption", "state_empty", "variables_database", "environment_database", "variables_decryption", "environment_decryption", "set_variable_decryption", "run_variable_decryption", "plan_descriptor", "plan_download", "plan_output_decryption", "plan_object_decryption", "plan_modules_decryption"} {
		for _, blobCapable := range []bool{false, true} {
			mode := "inline"
			if blobCapable {
				mode = "blob-reference"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				f := setupClaimRouteFixture(t)
				f.handler.inlineArtifactLimit = 1
				cfg := startRouteCases[2]
				if strings.HasPrefix(name, "plan_") {
					cfg = startRouteCases[4]
				}
				id, _, token := f.startCompletion(t, cfg)
				var run models.Run
				if err := f.db.First(&run, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				store := &requiredInputStore{Client: newSnapshotStore()}
				f.handler.storageClient = store
				f.handler.variableService = variable.NewServiceWithVariableSetsAndWorkspace(repository.NewVariableRepository(f.db), repository.NewVariableSetRepository(f.db), nil, []byte("0123456789abcdef0123456789abcdef"))
				f.handler.stateService = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), store, nil, f.handler.cryptoService)
				group := f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil))
				group.GET("/jobs/:id/artifacts", middleware.JobData(), f.handler.GetJobArtifacts)
				group.GET("/jobs/:id/blob/*name", middleware.JobData(), f.handler.GetJobBlob)
				group.GET("/jobs/:id/plan", middleware.JobData(), f.handler.DownloadPlan)
				group.GET("/jobs/:id/plan-modules", middleware.JobData(), f.handler.DownloadPlanModules)
				path := "/jobs/" + id + "/artifacts"
				failure := errors.New("required input storage interrupted")
				const secret = "value from before the restore"
				oldKey, err := crypto.NewCryptoService([]byte(strings.Repeat("a", 32)))
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := oldKey.Encrypt(secret)
				if err != nil {
					t.Fatal(err)
				}
				var unreadable, missingKind, missingKey, stateValidator, storedPlan string
				switch name {
				case "configuration_storage", "configuration_missing", "configuration_blob_missing", "configuration_unavailable":
					cv := &models.ConfigurationVersion{WorkspaceID: run.WorkspaceID, Status: models.ConfigurationVersionStatusUploaded}
					if err := f.db.Create(cv).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Where("id = ?", cv.ID).Delete(&models.ConfigurationVersion{}) })
					if err := f.db.Model(&models.Run{}).Where("id = ?", id).Update("configuration_version_id", cv.ID).Error; err != nil {
						t.Fatal(err)
					}
					store.getError = failure
					if name == "configuration_unavailable" {
						f.handler.storageClient = nil
					}
					if name == "configuration_missing" || name == "configuration_blob_missing" {
						store.getError = nil
						missingKind, missingKey = "configuration archive", cv.TarballKey()
						if name == "configuration_blob_missing" {
							path = "/jobs/" + id + "/blob/config.tar.gz"
							stateValidator = fmt.Sprintf(`"%x"`, sha256.Sum256([]byte("configuration")))
						}
						if err := store.Put(t.Context(), missingKey, []byte("configuration")); err != nil {
							t.Fatal(err)
						}
						if err := store.Delete(t.Context(), missingKey); err != nil {
							t.Fatal(err)
						}
					}
				case "state_storage", "state_missing", "state_blob_missing", "state_decryption", "state_blob_decryption", "state_empty":
					sv := &models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
					if err := f.db.Create(sv).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Where("id = ?", sv.ID).Delete(&models.StateVersion{}) })
					store.getError = failure
					if name == "state_missing" || name == "state_blob_missing" {
						store.getError = nil
						missingKind, missingKey = "state object", sv.ObjectKey()
						plain := []byte(`{"version":4,"resources":[]}`)
						if name == "state_blob_missing" {
							path = "/jobs/" + id + "/blob/state"
							stateValidator = fmt.Sprintf(`"%x"`, sha256.Sum256(plain))
						}
						if err := store.Put(t.Context(), sv.ObjectKey(), plain); err != nil {
							t.Fatal(err)
						}
						if err := store.Delete(t.Context(), sv.ObjectKey()); err != nil {
							t.Fatal(err)
						}
					}
					if name == "state_empty" {
						store.getError = nil
						if err := store.Put(t.Context(), models.StateObjectKey(run.WorkspaceID, 1), nil); err != nil {
							t.Fatal(err)
						}
					}
					if name == "state_decryption" || name == "state_blob_decryption" {
						if name == "state_blob_decryption" {
							path = "/jobs/" + id + "/blob/state"
						}
						store.getError = nil
						unreadable = "state"
						plain := []byte(`{"version":4,"resources":[]}`)
						stateValidator = fmt.Sprintf(`"%x"`, sha256.Sum256(plain))
						raw, err := oldKey.EncryptAtRest(plain)
						if err != nil {
							t.Fatal(err)
						}
						if err := store.Put(t.Context(), models.StateObjectKey(run.WorkspaceID, 1), raw); err != nil {
							t.Fatal(err)
						}
					}
				case "variables_decryption", "environment_decryption":
					category := "terraform"
					if name == "environment_decryption" {
						category = "env"
					}
					unreadable = "required_secret"
					v := &models.Variable{WorkspaceID: run.WorkspaceID, Key: "required_secret", Value: sealed, Encrypted: true, Sensitive: true, Category: category}
					if err := f.db.Create(v).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Where("id = ?", v.ID).Delete(&models.Variable{}) })
				case "set_variable_decryption":
					unreadable = "set_secret"
					set := &models.VariableSet{OrganizationID: f.orgA, Name: "restored-inputs", Global: true}
					if err := f.db.Create(set).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Delete(set) })
					value := &models.VariableSetVariable{VariableSetID: set.ID, Key: unreadable, Value: sealed, Encrypted: true, Sensitive: true, Category: "terraform"}
					if err := f.db.Create(value).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Delete(value) })
				case "run_variable_decryption":
					unreadable = "run_secret"
					value := &models.RunVariable{RunID: id, Key: unreadable, SealedValue: sealed}
					if err := f.db.Create(value).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { f.db.Delete(value) })
				case "plan_output_decryption":
					unreadable = "saved plan output"
					models.SetPlanOutputSealer(oldKey)
					t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
					if err := f.db.Model(&models.Run{}).Where("id = ?", id).
						Update("plan_output", models.PlanOutput{"private": secret, "AddCount": 1}).Error; err != nil {
						t.Fatal(err)
					}
					models.SetPlanOutputSealer(f.handler.cryptoService)
					if err := f.db.Raw("SELECT plan_output::text FROM runs WHERE id = ?", id).Scan(&storedPlan).Error; err != nil {
						t.Fatal(err)
					}
				case "plan_object_decryption", "plan_modules_decryption":
					unreadable = "saved plan"
					path = "/jobs/" + id + "/plan"
					f.storeUnreadablePlan(t, store, oldKey, &run)
					if name == "plan_modules_decryption" {
						path = "/jobs/" + id + "/plan-modules"
					}
				case "plan_descriptor":
					store.listError = failure
				case "plan_download":
					store.getError = failure
					path = "/jobs/" + id + "/plan"
				}
				before := f.completionSnapshot(t, "runs", id)
				call := func() *httptest.ResponseRecorder {
					headers := map[string]string{runnercontract.ArtifactSequenceHeader: "1"}
					if blobCapable {
						headers[runnercontract.CapabilitiesHeader] = runnercontract.CapabilityBlob
					}
					if stateValidator != "" {
						headers["If-Match"] = stateValidator
					}
					return f.do(t, token.Token, http.MethodGet, path, nil, headers)
				}
				var rec *httptest.ResponseRecorder
				if name == "variables_database" || name == "environment_database" {
					occurrence := 1
					if name == "environment_database" {
						occurrence = 2
					}
					rec = runnerReadFailure(t, f.db, "variables", occurrence, failure, call)
				} else if missingKind != "" {
					logs := captureStdout(t, func() { rec = call() })
					assertMissingObjectLog(t, logs, "Missing "+missingKind+" for run "+id, missingKey)
				} else {
					rec = call()
				}
				if unreadable != "" {
					body := rec.Body.String()
					if rec.Code != http.StatusConflict || !strings.Contains(body, unreadable) ||
						!strings.Contains(body, "ENCRYPTION_KEY") || !strings.Contains(body, "encryption key") ||
						strings.Contains(body, sealed) || strings.Contains(body, secret) || strings.Contains(body, models.PlanOutputSealedKey) {
						t.Errorf("unreadable %s = HTTP %d %s, want 409 with key guidance", unreadable, rec.Code, body)
					}
				} else if missingKind != "" {
					if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), missingKind+" is missing") || !strings.Contains(rec.Body.String(), "object storage backup") {
						t.Errorf("missing input: HTTP %d %s, want 409 with restore guidance", rec.Code, rec.Body)
					}
				} else if rec.Code != http.StatusInternalServerError {
					t.Errorf("required read = HTTP %d, want 500", rec.Code)
				}
				after := f.completionSnapshot(t, "runs", id)
				var publicReason string
				if unreadable != "" || missingKind != "" && rec.Code == http.StatusConflict {
					// The only allowed change before completion is the server-owned reason.
					var refusal struct {
						Errors []struct{ Detail string }
					}
					if err := json.Unmarshal(rec.Body.Bytes(), &refusal); err != nil || len(refusal.Errors) != 1 {
						t.Fatalf("decoding the unreadable input refusal: %s (%v)", rec.Body, err)
					}
					publicReason = refusal.Errors[0].Detail
					detail, err := json.Marshal(publicReason)
					if err != nil {
						t.Fatal(err)
					}
					before = strings.Replace(before, `"status_detail": ""`, `"status_detail": `+string(detail), 1)
				}
				if after != before {
					t.Error("required-input refusal changed fields outside the public reason")
				}
				if code := errorCode(t, rec.Body.Bytes()); code != "" {
					t.Errorf("required read failure has stop code %q", code)
				}
				if (name == "state_decryption" || name == "variables_decryption" || name == "plan_output_decryption") && !blobCapable {
					t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
					var artifacts atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.HasSuffix(r.URL.Path, "/artifacts") {
							artifacts.Add(1)
						}
						f.router.ServeHTTP(w, r)
					}))
					defer server.Close()
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()
					client := executor.NewClient(server.URL, token.Token, f.runnerA1.ID.String())
					tofuexec.Execute(ctx, client, tofuexec.Job{ID: id, RunType: cfg.runType}, tofuexec.Options{})
					if err := f.db.Omit("PlanOutput").Take(&run, "id = ?", id).Error; err != nil {
						t.Fatal(err)
					}
					if artifacts.Load() != 1 || run.Status != models.RunStatusErrored || !strings.Contains(run.ErrorMessage, "ENCRYPTION_KEY") {
						t.Errorf("executor made %d artifacts requests and stored %s %q, want one request and an errored run with key guidance",
							artifacts.Load(), run.Status, run.ErrorMessage)
					}
					orgs := repository.NewOrganizationRepository(f.db)
					handler := terraform.NewRunHandlerV2(repository.NewRunRepository(f.db), repository.NewWorkspaceRepository(f.db), orgs,
						auth.NewService(repository.NewUserRepository(f.db)), store, nil, nil, nil, nil, repository.NewRunPhaseStateRepository(f.db),
						rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
						nil, nil, f.handler.cryptoService, repository.NewTaskStageRepository(f.db), nil, nil)
					api := gin.New()
					api.Use(testUserAuth())
					api.GET("/api/v2/runs/:id", handler.Get)
					api.GET("/api/v2/plans/:id", handler.GetPlan)
					api.GET("/api/v2/applies/:id", handler.GetApply)
					api.GET("/api/v2/runs/:id/logs", handler.GetLogs)
					api.GET("/api/v2/runs/:id/logs/plan", handler.GetPlanLogs)
					api.GET("/api/v2/runs/:id/logs/apply", handler.GetApplyLogs)
					owner := f.operatorOwner(t)
					response := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+id, owner, nil)
					if response.Code != http.StatusOK {
						t.Errorf("reading the refused run: HTTP %d %s, want 200", response.Code, response.Body)
					} else {
						var doc struct {
							Data struct{ Attributes terraform.RunAttributes }
						}
						if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil {
							t.Fatal(err)
						}
						attrs := doc.Data.Attributes
						if storedPlan != "" && !attrs.HasChanges {
							t.Error("the run lost its public change indicator")
						}
						if attrs.Status != string(models.RunStatusErrored) || attrs.ErrorMessage != publicReason {
							t.Errorf("public run status %q with error %q, want errored with key guidance for %s", attrs.Status, attrs.ErrorMessage, unreadable)
						}
					}
					// The CLI reads the phase before it opens the phase's log.
					phases := []string{"plans"}
					logs := []string{"/logs", "/logs/plan"}
					if cfg.runType == "apply" {
						phases, logs = append(phases, "applies"), append(logs, "/logs/apply")
					}
					for _, phase := range phases {
						rec := authzRequest(t, api, http.MethodGet, "/api/v2/"+phase+"/"+id, owner, nil)
						var doc struct {
							Data struct {
								Attributes struct {
									Status     string `json:"status"`
									LogReadURL string `json:"log-read-url"`
									HasChanges bool   `json:"has-changes"`
								}
							}
						}
						if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil ||
							doc.Data.Attributes.Status == "" || doc.Data.Attributes.LogReadURL == "" {
							t.Errorf("reading %s of the refused run: HTTP %d %s, want its status and log URL", phase, rec.Code, rec.Body)
						}
						if storedPlan != "" && phase == "plans" && !doc.Data.Attributes.HasChanges {
							t.Error("the plan lost its public change indicator")
						}
					}
					for _, route := range logs {
						rec := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+id+route, owner, nil)
						if rec.Code != http.StatusOK {
							t.Errorf("reading %s of the refused run: HTTP %d %s, want 200", route, rec.Code, rec.Body)
						}
						if route == "/logs" && !strings.Contains(rec.Body.String(), publicReason) {
							t.Errorf("the refused run's log = %q, want the reason %q", rec.Body, publicReason)
						}
					}
					if storedPlan != "" {
						var after string
						if err := f.db.Raw("SELECT plan_output::text FROM runs WHERE id = ?", id).Scan(&after).Error; err != nil {
							t.Fatal(err)
						}
						if after != storedPlan {
							t.Error("recording the refusal changed the sealed plan output")
						}
					}
				}
			})
		}
	}
}

// storeUnreadablePlan binds a saved plan with its modules to the apply attempt, sealed under key.
func (f *claimRouteFixture) storeUnreadablePlan(t *testing.T, store storage.Client, key *crypto.CryptoService, run *models.Run) {
	t.Helper()
	plan, modules := []byte("PK saved plan"), []byte("modules archive")
	planDigest, modulesDigest := sha256.Sum256(plan), sha256.Sum256(modules)
	artifact := models.RunnerPlanArtifact{
		ID: uuid.New(), RunID: run.ID, Attempt: run.Attempt, Input: models.RunnerPlanInput{RunID: run.ID, Attempt: run.Attempt, WorkspaceID: run.WorkspaceID},
		Digest: planDigest[:], SizeBytes: int64(len(plan)),
		ModulesDigest: modulesDigest[:], ModulesSizeBytes: int64(len(modules)),
	}
	if err := f.db.Create(&artifact).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("run_id = ?", run.ID).Delete(&models.RunnerPlanArtifact{})
		f.db.Where("run_id = ?", run.ID).Delete(&models.RunnerPlanInput{})
	})
	for object, body := range map[string][]byte{
		artifact.ObjectKey(): plan,
		models.PlanModulesObjectKey(run.ID, artifact.Attempt, hex.EncodeToString(modulesDigest[:])): modules,
	} {
		sealed, err := key.EncryptAtRest(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put(t.Context(), object, sealed); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *requiredInputStore) GetStream(ctx context.Context, key string) (io.ReadCloser, error) {
	if s.streamError != nil {
		return nil, s.streamError
	}
	return s.Client.GetStream(ctx, key)
}
