// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for large-artifact delivery (#933, D2, AC13): above the inline threshold a
// configuration tarball or a state reaches a capable runner through GET /runner/jobs/:id/blob/*name
// on the API itself, once per attempt and under the job token, never as a storage URL; an older
// agent still gets them inline. A large state is uploaded as a raw request body.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestBlob

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
)

func (f *agentPrepFixture) blobRouter(t *testing.T, store storage.Client) (*gin.Engine, *apikey.Service) {
	t.Helper()
	return f.blobRouterWithMutationAuthority(t, store, nil)
}

func (f *agentPrepFixture) blobRouterWithMutationAuthority(t *testing.T, store storage.Client, authority MutationAdmissionAuthority) (*gin.Engine, *apikey.Service) {
	t.Helper()
	cs := legacy.Keyring(t) // A saved plan and its apply use the same installation key.
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	stateSvc := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db), repository.NewWorkspaceRepository(f.db), store, nil, cs)
	h := &RunnerAgentHandler{
		db:                  f.db,
		runnerRepo:          repository.NewRunnerRepository(f.db),
		apiKeyService:       svc,
		ansibleJobRepo:      repository.NewAnsibleJobRepository(f.db),
		storageClient:       store,
		cryptoService:       cs,
		stateService:        stateSvc,
		mutationAuthority:   authority,
		inlineArtifactLimit: 64,
		registryHost:        "registry.example.test",
	}
	if authority != nil {
		h.SetPublicationCapacity(runnerTestPublicationCapacity(t))
	}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.GET("/jobs/:id/blob/*name", middleware.JobData(), h.GetJobBlob)
		authed.POST("/jobs/:id/state", middleware.JobData(), h.UploadState)
		authed.POST("/jobs/:id/complete", middleware.JobData(), h.JobComplete)
	}), svc
}

// seedClaimedPlan includes the original dispatch identity of a running plan.
func (f *agentPrepFixture) seedClaimedPlan(t *testing.T) *models.Run {
	t.Helper()
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	return run
}

// seedRunWithConfig seeds a run whose configuration version holds tarball.
func (f *agentPrepFixture) seedRunWithConfig(t *testing.T, store *snapshotStore, tarball []byte) *models.Run {
	t.Helper()
	run := f.seedClaimedPlan(t)
	cv := &models.ConfigurationVersion{ID: "cv-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], WorkspaceID: run.WorkspaceID, Status: models.ConfigurationVersionStatus("uploaded")}
	if err := f.db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", cv.ID).Delete(&models.ConfigurationVersion{}) })
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("configuration_version_id", cv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Put(t.Context(), "configuration-versions/"+cv.ID+"/config.tar.gz", tarball); err != nil {
		t.Fatal(err)
	}
	run.ConfigurationVersionID = &cv.ID
	return run
}

func artifactsAs(t *testing.T, r *gin.Engine, key, runID, capabilities string, extraHeaders ...map[string]string) (runnercontract.TofuArtifacts, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/runner/jobs/"+runID+"/artifacts", nil)
	req.Header.Set("X-Test-Key", key)
	if capabilities != "" {
		req.Header.Set(runnercontract.CapabilitiesHeader, capabilities)
	}
	for _, headers := range extraHeaders {
		for name, value := range headers {
			req.Header.Set(name, value)
		}
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts: %d (%s)", rec.Code, rec.Body.String())
	}
	var arts runnercontract.TofuArtifacts
	if err := json.Unmarshal(rec.Body.Bytes(), &arts); err != nil {
		t.Fatal(err)
	}
	return arts, rec.Body.String()
}

func TestPlanArtifacts_IndicateWhetherApplyIsPossible(t *testing.T) {
	for _, tc := range []struct {
		name        string
		operation   models.RunOperation
		speculative bool
		savePlan    bool
		want        bool
	}{
		{name: "plan only", operation: models.RunOperationPlanOnly, want: true},
		{name: "destroy preview", operation: models.RunOperationDestroy, speculative: true, want: true},
		{name: "destroy", operation: models.RunOperationDestroy},
		{name: "saved plan", operation: models.RunOperationPlanAndApply, savePlan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			router, keys, _ := f.planRouter(t, store)
			run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"main.tf": ""}))
			if err := f.db.Model(run).Updates(map[string]any{
				"operation": tc.operation, "save_plan": tc.savePlan,
				"claimed_run_type": runnercontract.ExecutableRunType(tc.operation, "plan"),
			}).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&models.ConfigurationVersion{ID: *run.ConfigurationVersionID}).
				Update("speculative", tc.speculative).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
				t.Fatalf("minting job token: status %d", code)
			}
			handout, _ := artifactsAs(t, router, "plan-job", run.ID, "")
			if handout.PlanOnly != tc.want {
				t.Errorf("plan_only = %v, want %v", handout.PlanOnly, tc.want)
			}
		})
	}
}

func TestBlob_LargeTarballThroughTheBlobRouteOnce(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.blobRouter(t, store)
	tarball := bytes.Repeat([]byte("large configuration "), 50)
	run := f.seedRunWithConfig(t, store, tarball)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}

	arts, raw := artifactsAs(t, r, "job", run.ID, runnercontract.CapabilityBlob)
	if arts.ConfigTarball != "" {
		t.Error("a tarball above the threshold was inlined")
	}
	if arts.ConfigTarballBlob == nil || arts.ConfigTarballBlob.Path != "/api/v2/runner/jobs/"+run.ID+"/blob/config.tar.gz" || arts.ConfigTarballBlob.SizeBytes != int64(len(tarball)) {
		t.Fatalf("config_tarball_blob = %+v", arts.ConfigTarballBlob)
	}
	sum := sha256.Sum256(tarball)
	if arts.ConfigTarballBlob.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("blob sha256 = %s", arts.ConfigTarballBlob.SHA256)
	}
	for _, leak := range []string{"http://", "https://", "X-Amz", "Signature="} {
		if strings.Contains(raw, leak) {
			t.Errorf("the artifacts response carries %q", leak)
		}
	}

	got := runnerDo(t, r, "job", http.MethodGet, arts.ConfigTarballBlob.Path, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), tarball) {
		t.Fatalf("blob download: %d, %d bytes", got.Code, got.Body.Len())
	}
	if again := runnerDo(t, r, "job", http.MethodGet, arts.ConfigTarballBlob.Path, nil); again.Code != http.StatusGone {
		t.Errorf("a second download of the same blob in the same attempt: %d, want 410", again.Code)
	}
	if other := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/../../etc", nil); other.Code != http.StatusNotFound {
		t.Errorf("an unknown blob name: %d, want 404", other.Code)
	}
}

func TestBlob_RestoresFinalizedStateInlineAndDeferred(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	router, keys := f.blobRouter(t, store)
	for _, mode := range []struct {
		name     string
		padding  int
		deferred bool
	}{
		{name: "inline", padding: 1},
		{name: "deferred", padding: 100, deferred: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			run := f.seedClaimedPlan(t)
			raw := []byte(`{"version":4,"serial":1,"lineage":"` + strings.Repeat("a", mode.padding) + `"}`)
			digest := sha256.Sum256(raw)
			publication := uuid.New()
			version := &models.StateVersion{
				WorkspaceID: run.WorkspaceID, Version: 1, PublicationID: &publication,
				ObjectDigest: digest[:], Size: int64(len(raw)),
			}
			if err := f.db.Create(version).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(version) })
			if err := store.Put(t.Context(), version.ObjectKey(), raw); err != nil {
				t.Fatal(err)
			}
			if err := store.Put(t.Context(), models.StateObjectKey(run.WorkspaceID, 1), []byte(`{"version":4,"serial":1,"lineage":"other"}`)); err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, mode.name); code != http.StatusOK {
				t.Fatalf("minting job token: status %d", code)
			}
			artifacts, _ := artifactsAs(t, router, mode.name, run.ID, runnercontract.CapabilityBlob)
			if artifacts.StateInput == nil || artifacts.StateInput.VersionID != version.ID || artifacts.StateInput.SHA256 != hex.EncodeToString(digest[:]) {
				t.Fatal("runner received the wrong state binding")
			}
			if mode.deferred {
				if artifacts.StateBlob == nil || artifacts.StateJSON != "" {
					t.Fatal("the state above the inline limit was not deferred")
				}
				rec := runnerDo(t, router, mode.name, http.MethodGet, artifacts.StateBlob.Path, nil)
				if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), raw) {
					t.Fatalf("deferred state used an unexpected object: status %d", rec.Code)
				}
				return
			}
			inline, err := base64.StdEncoding.DecodeString(artifacts.StateJSON)
			if err != nil || artifacts.StateBlob != nil || !bytes.Equal(inline, raw) {
				t.Fatal("inline state used an unexpected object")
			}
		})
	}
}

// A job-token client without the blob capability gets the tarball inline (#1276, AC-05).
func TestBlob_OlderAgentGetsTheTarballInline(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.blobRouter(t, store)
	tarball := bytes.Repeat([]byte("large configuration "), 50)
	run := f.seedRunWithConfig(t, store, tarball)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	arts, _ := artifactsAs(t, r, "job", run.ID, runnercontract.CapabilityPlaybookSnapshot)
	if arts.ConfigTarball == "" || arts.ConfigTarballBlob != nil {
		t.Fatalf("an agent without the blob capability got inline=%t blob=%+v, want the tarball inline", arts.ConfigTarball != "", arts.ConfigTarballBlob)
	}
}

func TestBlob_LargeStateUploadedAsARawBody(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.blobRouter(t, store)
	// Only an apply stores a state.
	run := f.seedApplyingRun(t)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	stateFile := []byte(`{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"blob-test","outputs":{},"resources":[]}`)
	rec := rawPost(t, r, "job", "/api/v2/runner/jobs/"+run.ID+"/state", stateFile)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("raw state upload: %d (%s)", rec.Code, rec.Body.String())
	}
	t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateVersion{}) })
	var n int64
	f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", run.WorkspaceID).Count(&n)
	if n != 1 {
		t.Fatalf("state versions after the upload = %d, want 1", n)
	}

	// The latest state is now delivered to a plan through the blob route too.
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
		Updates(map[string]any{"status": models.RunStatusPlanning, "claimed_phase": "plan", "claimed_run_type": "plan", "holds_state": false}).Error; err != nil {
		t.Fatal(err)
	}
	arts, _ := artifactsAs(t, r, "job", run.ID, runnercontract.CapabilityBlob)
	if arts.StateJSON != "" || arts.StateBlob == nil {
		t.Fatalf("state above the threshold: inline=%t blob=%+v", arts.StateJSON != "", arts.StateBlob)
	}
	got := runnerDo(t, r, "job", http.MethodGet, arts.StateBlob.Path, nil)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), stateFile) {
		t.Fatalf("state blob: %d (%s)", got.Code, got.Body.String())
	}
}

func TestReadRunnerStateReturnsCapacityWhenStoragePanics(t *testing.T) {
	f := setupAgentPrepFixture(t)
	run := f.seedClaimedPlan(t)
	version := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1, Size: 1024}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&version).Error; err != nil {
			t.Error(err)
		}
	})
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "test-profile-one"}
	capacity, err := state.NewPublicationCapacity(
		state.PublicationBudget{MemoryBytes: 2 << 30, ScratchBytes: 128 << 20, Operations: 1},
		[]runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true },
	)
	if err != nil {
		t.Fatal(err)
	}
	service := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
		repository.NewWorkspaceRepository(f.db), panicOnStateRead{newSnapshotStore()}, nil, nil)
	h := &RunnerAgentHandler{stateService: service, publicationCapacity: capacity}
	func() {
		defer func() {
			if recover() != "test state read" {
				t.Fatal("expected the storage read to panic")
			}
		}()
		_, _, _ = h.readRunnerState(t.Context(), profile.Name, &version)
	}()
	_, release, err := capacity.AcquireStateRead(profile, version.Size, false)
	if err != nil {
		t.Fatalf("acquiring capacity after the storage read: %v", err)
	}
	release()
}

type panicOnStateRead struct{ *snapshotStore }

func (panicOnStateRead) GetStream(context.Context, string) (io.ReadCloser, error) {
	panic("test state read")
}
