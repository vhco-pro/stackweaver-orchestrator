// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/backend/internal/executor/tofuexec"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func assertMissingObjectLog(t *testing.T, logs, owner, key string) {
	t.Helper()
	if strings.Count(logs, key) == 1 {
		for line := range strings.SplitSeq(logs, "\n") {
			if strings.Contains(line, owner) && strings.Contains(line, key) {
				return
			}
		}
	}
	t.Errorf("want one API log entry for %s with key %q, got %s", owner, key, logs)
}

func TestMissingRunState(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := newRunnerDeliveryFixture(t, "artifacts", []byte("configuration"))
	claim := f.claim
	claim.handler.inlineArtifactLimit = 1024
	var run models.Run
	if err := claim.db.Omit("PlanOutput").Take(&run, "id = ?", f.id).Error; err != nil {
		t.Fatal(err)
	}
	version := &models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
	if err := claim.db.Create(version).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { claim.db.Delete(version) })
	raw := []byte(`{"version":4,"resources":[]}`)
	key := version.ObjectKey()
	if err := f.store.Put(t.Context(), key, raw); err != nil {
		t.Fatal(err)
	}

	router := runnerReadDeliveryRouter(claim, true)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/complete") {
			claim.router.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == f.path {
			requests.Add(1)
		}
		router.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := executor.NewClient(server.URL, f.token.Token, claim.runnerA1.ID.String())

	var reads atomic.Int32
	f.store.read = func(ctx context.Context, objectKey string) ([]byte, error) {
		if objectKey == key && reads.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return f.store.Client.Get(ctx, objectKey)
	}
	healthyCtx, stopHealthyRead := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopHealthyRead()
	var artifacts runnercontract.TofuArtifacts
	if err := client.Artifacts(healthyCtx, f.id, &artifacts, func() int { return artifacts.ContractVersion }); err != nil || requests.Load() != 2 || artifacts.StateJSON == "" {
		t.Fatalf("state after outage: %d requests, error %v, state present %t", requests.Load(), err, artifacts.StateJSON != "")
	}
	if err := f.store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}

	orgs := repository.NewOrganizationRepository(claim.db)
	projects := repository.NewProjectRepository(claim.db)
	handler := terraform.NewStateVersionHandlerV2(repository.NewStateVersionRepository(claim.db), repository.NewWorkspaceRepository(claim.db), projects,
		auth.NewService(repository.NewUserRepository(claim.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(claim.db), projects),
		claim.handler.stateService, f.store, nil, nil)
	api := gin.New()
	api.Use(testUserAuth())
	api.GET("/api/v2/state-versions/:id/download", handler.Download)
	owner := claim.operatorOwner(t)
	var download *httptest.ResponseRecorder
	logs := captureStdout(t, func() {
		download = authzRequest(t, api, http.MethodGet, "/api/v2/state-versions/"+version.ID+"/download", owner, nil)
	})
	assertMissingObjectLog(t, logs, "Missing state object for workspace "+run.WorkspaceID, key)
	_, detail := runnercontract.DecodeError(download.Body.Bytes())
	if download.Code != http.StatusConflict || !strings.Contains(detail, "state object is missing") || !strings.Contains(detail, "object storage backup") {
		t.Errorf("state download: HTTP %d, %s", download.Code, download.Body)
	}

	// Completion travels through the same job-token handler as other claim tests.
	requests.Store(0)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var result tofuexec.Result
	logs = captureStdout(t, func() {
		result = tofuexec.Execute(ctx, client, tofuexec.Job{ID: f.id, RunType: startRouteCases[2].runType}, tofuexec.Options{})
	})
	assertMissingObjectLog(t, logs, "Missing state object for run "+f.id, key)
	if err := claim.db.Omit("PlanOutput").Take(&run, "id = ?", f.id).Error; err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || run.Status != models.RunStatusErrored || detail == "" || !strings.Contains(run.ErrorMessage, detail) {
		t.Errorf("state: %d requests, result %s %v, run %s %q", requests.Load(), result.Status, result.Err, run.Status, run.ErrorMessage)
	}
	runs := terraform.NewRunHandlerV2(repository.NewRunRepository(claim.db), repository.NewWorkspaceRepository(claim.db), orgs,
		auth.NewService(repository.NewUserRepository(claim.db)), f.store, nil, nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(claim.db), projects),
		nil, nil, claim.handler.cryptoService, repository.NewTaskStageRepository(claim.db), nil, nil)
	api.GET("/api/v2/runs/:id", runs.Get)
	response := authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+f.id, owner, nil)
	var doc struct {
		Data struct{ Attributes terraform.RunAttributes }
	}
	if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil || response.Code != http.StatusOK ||
		doc.Data.Attributes.ErrorMessage != detail {
		t.Errorf("public run: HTTP %d %s, error %v, want the state download's reason %q", response.Code, response.Body, err, detail)
	}
}

func TestMissingConfigurationArchive(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	f := newRunnerDeliveryFixture(t, "artifacts", gzTar(t, map[string]string{"main.tf": ""}))
	claim := f.claim
	var run models.Run
	if err := claim.db.Omit("PlanOutput").Take(&run, "id = ?", f.id).Error; err != nil {
		t.Fatal(err)
	}
	var configuration models.ConfigurationVersion
	if err := claim.db.Take(&configuration, "id = ?", run.ConfigurationVersionID).Error; err != nil {
		t.Fatal(err)
	}
	key := configuration.TarballKey()
	var reads atomic.Int32
	f.store.read = func(ctx context.Context, objectKey string) ([]byte, error) {
		if objectKey == key && reads.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return f.store.Client.Get(ctx, objectKey)
	}
	router := runnerReadDeliveryRouter(claim, true)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/complete") {
			claim.router.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == f.path {
			requests.Add(1)
		}
		router.ServeHTTP(w, r)
	}))
	defer server.Close()
	healthyCtx, stopHealthyRead := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopHealthyRead()
	if err := f.fetch(healthyCtx, server.URL); err != nil || requests.Load() != 2 {
		t.Fatalf("configuration after outage: %d artifacts requests, error %v", requests.Load(), err)
	}
	if err := f.store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}

	requests.Store(0)
	client := executor.NewClient(server.URL, f.token.Token, claim.runnerA1.ID.String())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var result tofuexec.Result
	logs := captureStdout(t, func() {
		result = tofuexec.Execute(ctx, client, tofuexec.Job{ID: f.id, RunType: startRouteCases[2].runType}, tofuexec.Options{})
	})
	assertMissingObjectLog(t, logs, "Missing configuration archive for run "+f.id, key)
	const detail = "The configuration archive is missing. Ask your administrator to restore it from the object storage backup."
	var refusal *executor.StatusError
	if requests.Load() != 1 || !errors.As(result.Err, &refusal) || refusal.Code != http.StatusConflict || refusal.Detail != detail {
		t.Errorf("missing configuration: %d artifacts requests, error %v, want one 409 with %q", requests.Load(), result.Err, detail)
	}
	orgs := repository.NewOrganizationRepository(claim.db)
	projects := repository.NewProjectRepository(claim.db)
	runs := terraform.NewRunHandlerV2(repository.NewRunRepository(claim.db), repository.NewWorkspaceRepository(claim.db), orgs,
		auth.NewService(repository.NewUserRepository(claim.db)), f.store, nil, nil, nil, nil, nil,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(claim.db), projects),
		nil, nil, claim.handler.cryptoService, repository.NewTaskStageRepository(claim.db), nil, nil)
	api := gin.New()
	api.Use(testUserAuth())
	api.GET("/api/v2/runs/:id", runs.Get)
	assertPublicMissingInput(t, authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+f.id, claim.operatorOwner(t), nil), detail)
}

func assertPublicMissingInput(t *testing.T, response *httptest.ResponseRecorder, detail string) {
	t.Helper()
	var doc struct {
		Data struct{ Attributes terraform.RunAttributes }
	}
	if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil || response.Code != http.StatusOK ||
		doc.Data.Attributes.Status != string(models.RunStatusErrored) || doc.Data.Attributes.ErrorMessage != detail {
		t.Errorf("public run: HTTP %d %s, error %v, want an errored run with %q", response.Code, response.Body, err, detail)
	}
}

// A launch of a fresh playbook reuses its snapshot only after a successful sync, so a snapshot that storage has
// lost must not count as one until its cache timeout ends (#549).
func TestMissingPlaybookSnapshotEndsItsReuse(t *testing.T) {
	for _, tc := range []struct{ name, mode, upload, status string }{
		{"fresh", models.PlaybookSourceModeFresh, "published", "failed"},
		{"fresh, after a newer one was published", models.PlaybookSourceModeFresh, "older", "successful"},
		{"cached, whose page shows the missing snapshot", models.PlaybookSourceModeCached, "published", "successful"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := runnerDeliverySnapshot(t, gzTar(t, map[string]string{"site.yml": "- hosts: all\n"}))
			claim := f.claim
			var job models.AnsibleJob
			if err := claim.db.Take(&job, "id = ?", f.id).Error; err != nil {
				t.Fatal(err)
			}
			columns := map[string]any{
				"source_mode": tc.mode, "update_cache_timeout": 3600, "last_sync_status": "successful",
				"published_snapshot_id": job.PlaybookSnapshotUploadID,
			}
			if tc.upload == "older" {
				columns["published_snapshot_id"] = nil
			}
			if err := claim.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", *job.PlaybookID).Updates(columns).Error; err != nil {
				t.Fatal(err)
			}
			if err := claim.handler.storageClient.Delete(t.Context(), ansible.PlaybookCaptureKey(*job.PlaybookID, *job.PlaybookSnapshotUploadID)); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(runnerReadDeliveryRouter(claim, true))
			defer server.Close()
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+f.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+f.token.Token)
			request.Header.Set("X-Runner-ID", claim.runnerA1.ID.String())
			request.Header.Set("If-Match", assignedSnapshotValidator(*job.PlaybookSnapshotUploadID))
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusConflict {
				t.Fatalf("snapshot download: HTTP %d, want 409", response.StatusCode)
			}
			var playbook models.AnsiblePlaybook
			if err := claim.db.Take(&playbook, "id = ?", *job.PlaybookID).Error; err != nil {
				t.Fatal(err)
			}
			if playbook.LastSyncStatus != tc.status || (tc.status == "failed") != strings.Contains(playbook.LastSyncError, "missing from storage") {
				t.Errorf("the playbook shows its sync as %q (%q), want %q", playbook.LastSyncStatus, playbook.LastSyncError, tc.status)
			}
		})
	}
}

func TestMissingPlaybookSnapshot(t *testing.T) {
	f := runnerDeliverySnapshot(t, gzTar(t, map[string]string{"site.yml": "- hosts: all\n"}))
	claim := f.claim
	var job models.AnsibleJob
	if err := claim.db.Take(&job, "id = ?", f.id).Error; err != nil {
		t.Fatal(err)
	}
	key := ansible.PlaybookCaptureKey(*job.PlaybookID, *job.PlaybookSnapshotUploadID)
	store := claim.handler.storageClient
	router := runnerReadDeliveryRouter(claim, true)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/complete"):
			claim.router.ServeHTTP(w, r)
		case r.URL.Path == f.path:
			requests.Add(1)
			router.ServeHTTP(w, r)
		default:
			router.ServeHTTP(w, r)
		}
	}))
	defer server.Close()
	client := executor.NewClient(server.URL, f.token.Token, claim.runnerA1.ID.String())
	var reads atomic.Int32
	claim.handler.storageClient = runnerDeliveryStorage{Client: store, open: func(ctx context.Context, objectKey string) (io.ReadCloser, error) {
		if reads.Add(1) == 1 {
			return nil, errors.New("storage unavailable")
		}
		return store.GetStream(ctx, objectKey)
	}}
	ref := runnercontract.BlobRef{Path: f.path, SHA256: sha256Hex(f.payload), SizeBytes: int64(len(f.payload))}
	dest := filepath.Join(t.TempDir(), "snapshot.tar.gz")
	healthyCtx, stopHealthyRead := context.WithTimeout(t.Context(), 5*time.Second)
	defer stopHealthyRead()
	validator := assignedSnapshotValidator(*job.PlaybookSnapshotUploadID)
	if err := client.DownloadVerified(healthyCtx, ref, validator, dest, int64(len(f.payload))); err != nil || requests.Load() != 2 {
		t.Fatalf("snapshot after outage: %d requests, error %v", requests.Load(), err)
	}
	if err := store.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+f.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+f.token.Token)
	request.Header.Set("If-Match", validator)
	var logs bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &logs})
	defer logger.Init("")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, detail := runnercontract.DecodeError(body)
	logOwner := "Missing playbook snapshot for playbook " + job.PlaybookID.String() + ", job " + f.id
	assertMissingObjectLog(t, logs.String(), logOwner, key)
	if response.StatusCode != http.StatusConflict || !strings.Contains(detail, "playbook snapshot is missing") || !strings.Contains(detail, "Sync the playbook") {
		t.Errorf("snapshot download: HTTP %d %s", response.StatusCode, body)
	}
	requests.Store(0)
	logs.Reset()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := ansibleexec.Execute(ctx, client, ansibleexec.Job{ID: f.id}, ansibleexec.Options{WorkRoot: t.TempDir()})
	assertMissingObjectLog(t, logs.String(), logOwner, key)
	if err := claim.db.Take(&job, "id = ?", f.id).Error; err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || job.Status != models.AnsibleJobStatusFailed || detail == "" || !strings.Contains(job.ErrorMessage, detail) {
		t.Errorf("snapshot: %d requests, result %s %q, job %s %q", requests.Load(), result.Status, result.ErrorMessage, job.Status, job.ErrorMessage)
	}
}

func TestMissingSavedPlan(t *testing.T) {
	f := setupAgentPrepFixture(t)
	router, keys := f.jobDataRouter(t)
	run := f.seedRun(t, f.runnerA1)
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("minting plan job token: HTTP %d", code)
	}
	collectPlanInputs(t, router, "plan-job", run.ID)
	path := "/api/v2/runner/jobs/" + run.ID + "/plan"
	plan := []byte("PK\x03\x04 saved plan")
	if rec := rawPost(t, router, "plan-job", path, plan); rec.Code != http.StatusOK {
		t.Fatalf("finalizing saved plan: HTTP %d %s", rec.Code, rec.Body)
	}
	artifact, found, err := repository.NewRunRepository(f.db).RunnerPlanArtifact(t.Context(), run.ID, 1)
	if err != nil || !found {
		t.Fatalf("reading finalized plan: found %t, %v", found, err)
	}
	f.startSavedPlanApply(t, router, keys, run.ID)
	if err := f.db.Model(run).Update("claim_recovery", true).Error; err != nil {
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	key := artifact.ObjectKey()
	if err := f.jobDataStore.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			requests.Add(1)
		}
		r.Header.Set("X-Test-Key", "apply-job")
		router.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := executor.NewClient(server.URL, "apply-job", f.runnerA1.ID.String())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ref := runnercontract.BlobRef{Path: path, SHA256: digestOf(plan), SizeBytes: artifact.SizeBytes}
	dest := filepath.Join(t.TempDir(), "plan")
	logs := captureStdout(t, func() {
		err = client.DownloadVerified(ctx, ref, "\""+ref.SHA256+"\"", dest, 1024)
	})
	assertMissingObjectLog(t, logs, "Missing saved plan for run "+run.ID, key)
	const detail = "The saved plan is missing. Ask your administrator to restore it from the object storage backup."
	var refusal *executor.StatusError
	if requests.Load() != 1 || !errors.As(err, &refusal) || refusal.Code != http.StatusNotFound || refusal.Detail != detail {
		t.Errorf("missing saved plan: %d requests, error %v, want one 404 with %q", requests.Load(), err, detail)
	}
	if err := client.Complete(ctx, run.ID, runnercontract.JobCompleteRequest{
		Attempt: 2, Phase: "apply", Status: "failed", ExitCode: 1, ErrorMessage: "downloading the saved plan",
	}); err != nil {
		t.Fatal(err)
	}
	response := runnerDo(t, f.engineRunReader(t), "", http.MethodGet, "/api/v2/runs/"+run.ID, nil)
	assertPublicMissingInput(t, response, detail)
}

// An object can disappear after /artifacts has issued its reference: the executor then asks for the
// blob once and the run shows the reason.
func TestMissingBlobAfterItsReference(t *testing.T) {
	for _, kind := range []string{"configuration", "state"} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
			f := newRunnerDeliveryFixture(t, "artifacts", gzTar(t, map[string]string{"main.tf": ""}))
			claim := f.claim
			claim.handler.inlineArtifactLimit = 1
			var run models.Run
			if err := claim.db.Omit("PlanOutput").Take(&run, "id = ?", f.id).Error; err != nil {
				t.Fatal(err)
			}
			var configuration models.ConfigurationVersion
			if err := claim.db.Take(&configuration, "id = ?", run.ConfigurationVersionID).Error; err != nil {
				t.Fatal(err)
			}
			version := &models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1}
			if err := claim.db.Create(version).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { claim.db.Delete(version) })
			if err := f.store.Put(t.Context(), version.ObjectKey(), []byte(`{"version":4,"resources":[]}`)); err != nil {
				t.Fatal(err)
			}
			key, reason := configuration.TarballKey(), "configuration archive is missing"
			if kind == "state" {
				key, reason = version.ObjectKey(), "state object is missing"
			}

			router := runnerReadDeliveryRouter(claim, true)
			var blobPath string
			var fetches atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/complete"):
					claim.router.ServeHTTP(w, r)
					return
				case r.URL.Path == blobPath:
					fetches.Add(1)
					if err := f.store.Delete(r.Context(), key); err != nil {
						t.Error(err)
					}
				}
				router.ServeHTTP(w, r)
			}))
			defer server.Close()
			client := executor.NewClient(server.URL, f.token.Token, claim.runnerA1.ID.String())
			var artifacts runnercontract.TofuArtifacts
			if err := client.Artifacts(t.Context(), f.id, &artifacts, nil); err != nil {
				t.Fatal(err)
			}
			ref := artifacts.ConfigTarballBlob
			if kind == "state" {
				ref = artifacts.StateBlob
			}
			if ref == nil {
				t.Fatalf("/artifacts issued no %s reference", kind)
			}
			blobPath = ref.Path

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var result tofuexec.Result
			logs := captureStdout(t, func() {
				result = tofuexec.Execute(ctx, client, tofuexec.Job{ID: f.id, RunType: startRouteCases[2].runType}, tofuexec.Options{})
			})
			assertMissingObjectLog(t, logs, f.id, key)
			var refusal *executor.StatusError
			if fetches.Load() != 1 || !errors.As(result.Err, &refusal) ||
				!strings.Contains(refusal.Detail, reason) || !strings.Contains(refusal.Detail, "object storage backup") {
				t.Fatalf("missing %s blob: %d fetches, error %v, want one refusal naming it", kind, fetches.Load(), result.Err)
			}
			orgs := repository.NewOrganizationRepository(claim.db)
			projects := repository.NewProjectRepository(claim.db)
			runs := terraform.NewRunHandlerV2(repository.NewRunRepository(claim.db), repository.NewWorkspaceRepository(claim.db), orgs,
				auth.NewService(repository.NewUserRepository(claim.db)), f.store, nil, nil, nil, nil, nil,
				rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(claim.db), projects),
				nil, nil, claim.handler.cryptoService, repository.NewTaskStageRepository(claim.db), nil, nil)
			api := gin.New()
			api.Use(testUserAuth())
			api.GET("/api/v2/runs/:id", runs.Get)
			assertPublicMissingInput(t, authzRequest(t, api, http.MethodGet, "/api/v2/runs/"+f.id, claim.operatorOwner(t), nil), refusal.Detail)
		})
	}
}
