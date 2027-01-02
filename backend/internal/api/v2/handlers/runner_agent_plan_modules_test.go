// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func (f *agentPrepFixture) planModulesRouter(t *testing.T, store *requiredInputStore) (*gin.Engine, *apikey.Service, *crypto.CryptoService) {
	t.Helper()
	cs := legacy.Keyring(t)
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db:             f.db,
		runnerRepo:     repository.NewRunnerRepository(f.db),
		apiKeyService:  svc,
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		storageClient:  store,
		cryptoService:  cs,
	}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.POST("/jobs/:id/plan", middleware.JobData(), h.UploadPlan)
		authed.POST("/jobs/:id/plan-modules", middleware.JobData(), h.UploadPlanModules)
		authed.GET("/jobs/:id/plan-modules", middleware.JobData(), h.DownloadPlanModules)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.POST("/jobs/:id/complete", middleware.JobData(), h.JobComplete)
	}), svc, cs
}

func uploadPlanNaming(t *testing.T, r *gin.Engine, key, runID string, plan []byte, modulesSHA string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+runID+"/plan", bytes.NewReader(plan))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", key)
	if modulesSHA != "" {
		req.Header.Set(runnercontract.PlanModulesHeader, modulesSHA)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestSavedPlan_CleansUnusedObjectsAfterUploadFailure(t *testing.T) {
	for _, tc := range []struct {
		name        string
		code        int
		boundBefore bool
	}{
		{name: "readback unavailable", code: http.StatusInternalServerError},
		{name: "run deleted during readback", code: http.StatusInternalServerError},
		{name: "workspace state moved", code: http.StatusConflict},
		{name: "workspace state moved before retry", code: http.StatusConflict, boundBefore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := &requiredInputStore{Client: newSnapshotStore()}
			r, svc, _ := f.planModulesRouter(t, store)
			run := f.seedRun(t, f.runnerA1)
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
				t.Fatalf("minting job token: status %d", code)
			}
			collectPlanInputs(t, r, "plan-job", run.ID)
			modules := []byte("staged modules")
			if rec := rawPost(t, r, "plan-job", planModulesPath(run.ID), modules); rec.Code != http.StatusOK {
				t.Fatalf("staging modules: status %d, response %s", rec.Code, rec.Body.String())
			}
			plan := []byte("PK\x03\x04 saved plan")
			var want []string
			if tc.boundBefore {
				if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, digestOf(modules)); rec.Code != http.StatusOK {
					t.Fatalf("finalizing initial plan: status %d, response %s", rec.Code, rec.Body.String())
				}
				bound, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
				if err != nil || !found {
					t.Fatalf("reading initial binding: found %v, error %v", found, err)
				}
				want = append(want, bound.ObjectKey(), models.PlanModulesObjectKey(run.ID, 1, digestOf(modules)))
				if rec := rawPost(t, r, "plan-job", planModulesPath(run.ID), []byte("unused modules")); rec.Code != http.StatusOK {
					t.Fatalf("staging unused modules: status %d, response %s", rec.Code, rec.Body.String())
				}
			}
			readback := false
			store.read = func(ctx context.Context, key string) ([]byte, error) {
				if strings.HasSuffix(key, "/plan.out") {
					readback = true
					switch tc.name {
					case "readback unavailable":
						return nil, errors.New("reading the new object")
					case "run deleted during readback":
						if err := f.db.Delete(run).Error; err != nil {
							t.Fatal(err)
						}
					case "workspace state moved", "workspace state moved before retry":
						if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).
							UpdateColumn("state_generation", 1).Error; err != nil {
							t.Fatal(err)
						}
					}
				}
				return store.Client.Get(ctx, key)
			}
			if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, digestOf(modules)); rec.Code != tc.code {
				t.Fatalf("upload status = %d, want %d, response %s", rec.Code, tc.code, rec.Body.String())
			}
			if !readback {
				t.Fatal("upload did not reach plan readback")
			}
			if tc.name == "readback unavailable" {
				want = append(want, models.PlanModulesObjectKey(run.ID, 1, digestOf(modules)))
			}
			objects, err := store.List(t.Context(), models.RunStoragePrefix(run.ID))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, object := range objects {
				got = append(got, object.Key)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("objects after refused upload = %v, want %v", got, want)
			}
		})
	}
}

// AC-11: the staged archive finalizes with the plan, encrypted at rest, and the apply phase gets
// exactly it through the plan's checks.
func TestPlanModules_FinalizeWithThePlan(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := &requiredInputStore{Client: newSnapshotStore()}
	r, svc, cs := f.planModulesRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	collectPlanInputs(t, r, "plan-job", run.ID)
	legacyArchive := legacy.Values(t)["plan module archives"]
	modules := []byte(legacyArchive.Plaintext)
	other := []byte("a stale archive from an earlier try")
	path := "/api/v2/runner/jobs/" + run.ID + "/plan-modules"
	if rec := rawPost(t, r, "plan-job", path, other); rec.Code != http.StatusOK {
		t.Fatalf("stage: %d (%s)", rec.Code, rec.Body.String())
	}
	slowRunnerUpload(t, r, path, "plan-job", modules, nil)
	// Staging the same bytes again is idempotent.
	if rec := rawPost(t, r, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan-modules", modules); rec.Code != http.StatusOK {
		t.Fatalf("restage: %d", rec.Code)
	}
	key := models.PlanModulesObjectKey(run.ID, 1, digestOf(modules))
	raw, err := store.Get(t.Context(), key)
	if err != nil {
		t.Fatal("the staged modules archive was not stored")
	}
	legacy.CheckSealed(t, cs, string(raw))
	opened, err := cs.DecryptAtRest(raw, nil)
	if err != nil || !bytes.Equal(opened, modules) {
		t.Fatal("the current archive did not open to the staged bytes")
	}
	if err := store.Put(t.Context(), key, []byte(legacyArchive.Ciphertext)); err != nil {
		t.Fatal("storing the legacy staged modules archive")
	}
	plan := []byte("PK\x03\x04 saved plan")
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, digestOf(modules)); rec.Code != http.StatusOK {
		t.Fatalf("plan upload: %d (%s)", rec.Code, rec.Body.String())
	}
	artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
	if err != nil || !found || hex.EncodeToString(artifact.ModulesDigest) != digestOf(modules) || artifact.ModulesSizeBytes != int64(len(modules)) {
		t.Fatalf("plan record modules binding = %x/%d, %v %v", artifact.ModulesDigest, artifact.ModulesSizeBytes, found, err)
	}
	if _, err := store.Get(t.Context(), models.PlanModulesObjectKey(run.ID, 1, digestOf(other))); err == nil {
		t.Fatal("a staged archive the plan does not name survived finalization")
	}

	f.startSavedPlanApply(t, r, svc, run.ID)
	rec := runnerDo(t, r, "apply-job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/artifacts", nil)
	var arts runnercontract.TofuArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &arts) != nil || arts.Plan == nil || arts.Plan.Modules == nil {
		t.Fatalf("apply artifacts: %d %s", rec.Code, rec.Body.String())
	}
	ref := arts.Plan.Modules
	if ref.SHA256 != digestOf(modules) || ref.SizeBytes != int64(len(modules)) || ref.Path != "/api/v2/runner/jobs/"+run.ID+"/plan-modules" {
		t.Fatalf("modules ref = %+v", ref)
	}
	got := runnerDo(t, r, "apply-job", http.MethodGet, ref.Path, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), modules) || got.Header().Get("ETag") != "\""+ref.SHA256+"\"" {
		t.Fatalf("download: %d %d bytes etag %q", got.Code, got.Body.Len(), got.Header().Get("ETag"))
	}
	if stale := runnerDo(t, r, "plan-job", http.MethodGet, ref.Path, nil); stale.Code != http.StatusForbidden {
		t.Errorf("download with the plan attempt's token: %d, want 403", stale.Code)
	}
	if late := rawPost(t, r, "apply-job", "/api/v2/runner/jobs/"+run.ID+"/plan-modules", modules); late.Code != http.StatusConflict {
		t.Errorf("staging during apply: %d, want 409", late.Code)
	}
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	if err := f.db.Model(run).Update("claim_recovery", true).Error; err != nil {
		t.Fatal(err)
	}
	var requests, reads atomic.Int32
	store.read = func(ctx context.Context, objectKey string) ([]byte, error) {
		if objectKey == key && reads.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return store.Client.Get(ctx, objectKey)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == ref.Path {
			requests.Add(1)
		}
		req.Header.Set("X-Test-Key", "apply-job")
		r.ServeHTTP(w, req)
	}))
	defer server.Close()
	client := executor.NewClient(server.URL, "apply-job", f.runnerA1.ID.String())
	validator := "\"" + ref.SHA256 + "\""
	healthyCtx, stopHealthyRead := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopHealthyRead()
	if err := client.DownloadVerified(healthyCtx, *ref, validator, filepath.Join(t.TempDir(), "modules"), MaxPlanModulesBytes); err != nil || requests.Load() != 2 {
		t.Fatalf("modules after outage: %d requests, error %v", requests.Load(), err)
	}
	if err := store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	requests.Store(0)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	dest := filepath.Join(t.TempDir(), "missing-modules")
	logs := captureStdout(t, func() {
		err = client.DownloadVerified(ctx, *ref, validator, dest, MaxPlanModulesBytes)
	})
	assertMissingObjectLog(t, logs, "Missing saved plan modules archive for run "+run.ID, key)
	const detail = "The saved plan modules archive is missing. Ask your administrator to restore it from the object storage backup."
	var refusal *executor.StatusError
	if requests.Load() != 1 || !errors.As(err, &refusal) || refusal.Code != http.StatusNotFound || refusal.Detail != detail {
		t.Errorf("missing modules archive: %d requests, error %v, want one 404 with %q", requests.Load(), err, detail)
	}
	if err := client.Complete(ctx, run.ID, runnercontract.JobCompleteRequest{
		Attempt: 2, Phase: "apply", Status: "failed", ExitCode: 1, ErrorMessage: "downloading the saved plan modules",
	}); err != nil {
		t.Fatal(err)
	}
	assertPublicMissingInput(t, runnerDo(t, f.engineRunReader(t), "", http.MethodGet, "/api/v2/runs/"+run.ID, nil), detail)
}

// AC-11: a plan naming an archive that was never staged, or naming one that differs, finalizes
// nothing; a plan naming none records no modules.
func TestPlanModules_UnmatchedDigestFinalizesNothing(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := &requiredInputStore{Client: newSnapshotStore()}
	r, svc, _ := f.planModulesRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	collectPlanInputs(t, r, "plan-job", run.ID)
	plan := []byte("PK\x03\x04 saved plan")
	never := digestOf([]byte("never staged"))
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, never); rec.Code != http.StatusConflict {
		t.Fatalf("never-staged digest: %d, want 409", rec.Code)
	}
	if _, found, _ := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1); found {
		t.Fatal("a plan naming an unstaged archive was finalized")
	}
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, "not-a-digest"); rec.Code != http.StatusConflict {
		t.Fatalf("malformed digest: %d, want 409", rec.Code)
	}
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, ""); rec.Code != http.StatusOK {
		t.Fatalf("plan without modules: %d (%s)", rec.Code, rec.Body.String())
	}
	artifact, found, _ := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
	if !found || artifact.ModulesDigest != nil {
		t.Fatalf("plan without modules recorded %x", artifact.ModulesDigest)
	}
	// The finalized plan named no modules, so a later replay naming some is a different plan.
	staged := []byte("modules")
	if rec := rawPost(t, r, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan-modules", staged); rec.Code != http.StatusOK {
		t.Fatalf("stage: %d", rec.Code)
	}
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, digestOf(staged)); rec.Code != http.StatusConflict {
		t.Fatalf("replay with different modules: %d, want 409", rec.Code)
	}
}
