// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func (f *agentPrepFixture) planModulesRouter(t *testing.T, store *snapshotStore) (*gin.Engine, *apikey.Service, *crypto.CryptoService) {
	t.Helper()
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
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

// AC-11: the staged archive finalizes with the plan, encrypted at rest, and the apply phase gets
// exactly it through the plan's checks.
func TestPlanModules_FinalizeWithThePlan(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc, cs := f.planModulesRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	collectPlanInputs(t, r, "plan-job", run.ID)
	modules := []byte("modules archive holding private module code: secret-module-body")
	other := []byte("a stale archive from an earlier try")
	for _, body := range [][]byte{other, modules} {
		if rec := rawPost(t, r, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan-modules", body); rec.Code != http.StatusOK {
			t.Fatalf("stage: %d (%s)", rec.Code, rec.Body.String())
		}
	}
	// Staging the same bytes again is idempotent.
	if rec := rawPost(t, r, "plan-job", "/api/v2/runner/jobs/"+run.ID+"/plan-modules", modules); rec.Code != http.StatusOK {
		t.Fatalf("restage: %d", rec.Code)
	}
	plan := []byte("PK\x03\x04 saved plan")
	if rec := uploadPlanNaming(t, r, "plan-job", run.ID, plan, digestOf(modules)); rec.Code != http.StatusOK {
		t.Fatalf("plan upload: %d (%s)", rec.Code, rec.Body.String())
	}
	artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
	if err != nil || !found || hex.EncodeToString(artifact.ModulesDigest) != digestOf(modules) || artifact.ModulesSizeBytes != int64(len(modules)) {
		t.Fatalf("plan record modules binding = %x/%d, %v %v", artifact.ModulesDigest, artifact.ModulesSizeBytes, found, err)
	}
	key := models.PlanModulesObjectKey(run.ID, 1, digestOf(modules))
	raw, err := store.Get(t.Context(), key)
	if err != nil || bytes.Contains(raw, []byte("secret-module-body")) {
		t.Fatalf("stored archive missing or readable as plaintext: %v", err)
	}
	if opened, err := cs.DecryptAtRest(raw, nil); err != nil || !bytes.Equal(opened, modules) {
		t.Fatalf("stored archive does not open: %v", err)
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
}

// AC-11: a plan naming an archive that was never staged, or naming one that differs, finalizes
// nothing; a plan naming none records no modules.
func TestPlanModules_UnmatchedDigestFinalizesNothing(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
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
