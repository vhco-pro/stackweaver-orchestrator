// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Every launcher uses job tokens (#1276, D4; AC-05). Registration refuses a launcher that does not
// declare the job-token capability with 422 launcher-upgrade-required and stores nothing; a runner
// already registered without it is refused on heartbeat, start and token, so it starts no claim
// and obtains no job principal; and every job-data route refuses a launcher token, so job data is
// reachable only with an admitted attempt's job token.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Rows are created under unique
// names and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestLauncherJobToken

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// jobTokenCapabilities is what a registration declares so that it is accepted: the job-token
// capability every launcher of this release declares.
var jobTokenCapabilities = []string{runnercontract.CapabilityJobToken}

func TestLauncherJobToken_RegistrationWithoutTheCapabilityIsRefused(t *testing.T) {
	f := setupAgentPrepFixture(t)
	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "jtreg-" + sfx, Email: "jtreg-" + sfx + "@test.local"}
	if err := f.db.Create(owner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", owner.ID).Delete(&models.User{}) })
	agent := &models.APIKey{
		Name: "jtreg-agent-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "jtreg-" + sfx, KeyPrefix: "tfe-j" + sfx[:3],
		Scopes: models.StringArray{"org:" + f.orgA.String() + ":runner:register"}, OrganizationID: &f.orgA, UserID: &owner.ID,
		IsAgentToken: true, AgentPoolID: &f.poolA,
	}
	if err := f.db.Create(agent).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", agent.ID).Delete(&models.APIKey{}) })
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	hosted, err := svc.UpsertHostedSecret("jtreg-hosted-"+sfx, hostedTestSecret())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", hosted.ID).Delete(&models.APIKey{}) })
	f.keys["agent"], f.keys["hosted"] = agent, hosted
	r := f.registerRouter(owner.ID)

	for name, tc := range map[string]struct {
		key  string
		body func(runnerName string) map[string]any
	}{
		"customer": {"agent", func(n string) map[string]any {
			return map[string]any{"agent_pool_id": f.poolA.String(), "name": n, "tofu_version": "1.9.0", "capabilities": []string{runnercontract.CapabilityBlob}}
		}},
		"customer declaring nothing": {"agent", func(n string) map[string]any {
			return map[string]any{"agent_pool_id": f.poolA.String(), "name": n, "tofu_version": "1.9.0"}
		}},
		"hosted": {"hosted", func(n string) map[string]any {
			return map[string]any{"name": n, "hosted": true, "engines": []string{"tofu"}, "driver": "kubernetes", "capabilities": []string{runnercontract.CapabilityWorkItems}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			runnerName := "jtreg-" + uuid.NewString()[:8]
			rec := runnerDo(t, r, tc.key, http.MethodPost, "/api/v2/runner/register", tc.body(runnerName))
			var n int64
			f.db.Model(&models.Runner{}).Where("name = ?", runnerName).Count(&n)
			if n != 0 {
				var stored models.Runner
				if f.db.First(&stored, "name = ?", runnerName).Error == nil {
					f.db.Where("scopes::text LIKE ?", "%runner:"+stored.ID.String()+":%").Delete(&models.APIKey{})
					f.db.Where("id = ?", stored.ID).Delete(&models.Runner{})
				}
				t.Errorf("a refused registration left %d runner row(s)", n)
			}
			if rec.Code != http.StatusUnprocessableEntity || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeLauncherUpgradeRequired {
				t.Fatalf("register = %d %s, want 422 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeLauncherUpgradeRequired)
			}
		})
	}

	t.Run("a launcher declaring job-token registers", func(t *testing.T) {
		runnerName := "jtreg-ok-" + uuid.NewString()[:8]
		rec := runnerDo(t, r, "agent", http.MethodPost, "/api/v2/runner/register", map[string]any{
			"agent_pool_id": f.poolA.String(), "name": runnerName, "tofu_version": "1.9.0",
			"capabilities": []string{runnercontract.CapabilityJobToken, runnercontract.CapabilityWorkItems},
		})
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("register = %d %s, want success", rec.Code, rec.Body.String())
		}
		var stored models.Runner
		if err := f.db.First(&stored, "name = ?", runnerName).Error; err != nil {
			t.Fatalf("no runner row after a successful registration: %v", err)
		}
		t.Cleanup(func() {
			f.db.Where("scopes::text LIKE ?", "%runner:"+stored.ID.String()+":%").Delete(&models.APIKey{})
			f.db.Where("id = ?", stored.ID).Delete(&models.Runner{})
		})
	})
}

// jobTokenLauncherRouter mounts the launcher-token routes and the job-data routes behind the guards
// routes.go gives them.
func (f *agentPrepFixture) jobTokenLauncherRouter() (*gin.Engine, *snapshotStore) {
	store := newSnapshotStore()
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db: f.db, apiKeyService: svc, runnerRepo: repository.NewRunnerRepository(f.db),
		poolRepo:       repository.NewAgentPoolRepository(f.db),
		jobExecRepo:    repository.NewRunnerJobExecutionRepository(f.db),
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		playbookRepo:   repository.NewAnsiblePlaybookRepository(f.db),
		vcsRegistry:    vcs.NewProviderRegistry(nil, nil, nil, nil),
		storageClient:  store,
	}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/heartbeat", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), h.Heartbeat)
		authed.POST("/jobs/:id/start", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), h.JobStart)
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), middleware.RequireJobTokenLauncher(), h.JobToken)
		authed.POST("/jobs/:id/state", middleware.JobData(), h.UploadState)
		authed.POST("/jobs/:id/plan", middleware.JobData(), h.UploadPlan)
		authed.GET("/jobs/:id/plan", middleware.JobData(), h.DownloadPlan)
		authed.GET("/jobs/:id/blob/*name", middleware.JobData(), h.GetJobBlob)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.GET("/jobs/:id/playbook-snapshot", middleware.JobData(), h.GetPlaybookSnapshot)
		authed.POST("/jobs/:id/snapshot", middleware.JobData(), h.UploadSnapshot)
	}), store
}

func TestLauncherJobToken_RegisteredLauncherWithoutTheCapabilityIsRefused(t *testing.T) {
	f := setupAgentPrepFixture(t)
	// The fixture's runners were inserted without capabilities, as a runner registered by a release
	// before job tokens is stored.
	if f.runnerA1.HasCapability(runnercontract.CapabilityJobToken) {
		t.Fatal("the fixture runner declares job-token")
	}
	r, _ := f.jobTokenLauncherRouter()
	job := f.seedJob(t, nil, nil)

	for _, call := range []struct {
		name, path string
		body       any
	}{
		{"heartbeat", "/api/v2/runner/heartbeat", map[string]any{"runner_id": f.runnerA1.ID.String(), "available_capacity": 1}},
		{"start", "/api/v2/runner/jobs/" + job.ID.String() + "/start", map[string]any{"runner_id": f.runnerA1.ID.String()}},
		{"token", "/api/v2/runner/jobs/" + job.ID.String() + "/token", nil},
	} {
		t.Run(call.name, func(t *testing.T) {
			rec := runnerDo(t, r, "a1", http.MethodPost, call.path, call.body)
			if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeLauncherUpgradeRequired {
				t.Errorf("%s = %d %s, want 403 %s", call.name, rec.Code, rec.Body.String(), runnercontract.ErrorCodeLauncherUpgradeRequired)
			}
		})
	}
	var after models.AnsibleJob
	if err := f.db.First(&after, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.RunnerID != nil || after.Attempt != job.Attempt || after.Status != models.AnsibleJobStatusPending {
		t.Errorf("the refused launcher claimed the job: runner %v attempt %d status %s", after.RunnerID, after.Attempt, after.Status)
	}
	var tokens int64
	f.db.Model(&models.APIKey{}).Where("kind = ? AND scopes::text LIKE ?", models.APIKeyKindJob, "%"+job.ID.String()+"%").Count(&tokens)
	if tokens != 0 {
		t.Errorf("%d job tokens were minted for the refused launcher", tokens)
	}
}

func TestLauncherJobToken_JobDataRefusesALauncherToken(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, store := f.jobTokenLauncherRouter()
	// A job the launcher holds: before #1276 a runner without job-token reached its data with its
	// launcher token.
	job := f.seedJob(t, nil, f.runnerA1)
	var before models.AnsibleJob
	if err := f.db.First(&before, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	id := job.ID.String()
	for _, call := range []jobDataCall{
		{method: http.MethodPost, path: "/api/v2/runner/jobs/" + id + "/state", body: f.stateUpload()},
		{method: http.MethodPost, path: "/api/v2/runner/jobs/" + id + "/plan", raw: true},
		{method: http.MethodGet, path: "/api/v2/runner/jobs/" + id + "/plan"},
		{method: http.MethodGet, path: "/api/v2/runner/jobs/" + id + "/blob/artifacts.tar.gz"},
		{method: http.MethodGet, path: "/api/v2/runner/jobs/" + id + "/artifacts"},
		{method: http.MethodGet, path: "/api/v2/runner/jobs/" + id + "/playbook-snapshot"},
		{method: http.MethodPost, path: "/api/v2/runner/jobs/" + id + "/snapshot", body: map[string]any{"runner_id": f.runnerA1.ID.String()}},
	} {
		t.Run(call.method+" "+call.path, func(t *testing.T) {
			code, _, body := f.doJobData(t, r, "a1", call)
			if code != http.StatusForbidden {
				t.Errorf("status %d %s, want 403", code, body)
			}
		})
	}
	objects, err := store.List(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 0 {
		t.Errorf("refused job-data calls stored %d objects", len(objects))
	}
	var after models.AnsibleJob
	if err := f.db.First(&after, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !after.UpdatedAt.Equal(before.UpdatedAt) || after.Status != before.Status {
		t.Errorf("refused job-data calls changed the job: status %s -> %s, updated_at %s -> %s", before.Status, after.Status, before.UpdatedAt, after.UpdatedAt)
	}
}
