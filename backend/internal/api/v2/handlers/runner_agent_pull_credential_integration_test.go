// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the per-job pull-credential route (#1276, D4; AC-05): a run image's
// registry credential is served, decrypted, only to the launcher holding the job's admitted current
// attempt, for the image its first job token recorded, even after the image setting changes; and to
// nobody else: not a launcher key before admission, not an executor's job token, not for a stale
// attempt, not another organization's launcher. A request writes nothing. An attempt whose decision
// recorded no image, or whose image has no credential, answers 404.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Rows are created under unique
// names and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestPullCredential

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type pullCredentialFixture struct {
	*agentPrepFixture
	r      *gin.Engine
	svc    *apikey.Service
	cs     *crypto.CryptoService
	hosted *models.Runner
}

func setupPullCredentialFixture(t *testing.T) *pullCredentialFixture {
	t.Helper()
	return setupPullCredentialFixtureWith(t, setupAgentPrepFixture(t))
}

func setupPullCredentialFixtureWith(t *testing.T, f *agentPrepFixture) *pullCredentialFixture {
	t.Helper()
	cs, err := crypto.NewCryptoService([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	hosted := &models.Runner{ID: uuid.New(), Kind: models.RunnerKindHosted, HostedGroup: "pullcred-" + sfx, Name: "pullcred-hosted-" + sfx, Status: models.RunnerStatusOnline, MaxConcurrentJobs: 2, RunnerType: models.RunnerTypeTofu}
	if err := f.db.Create(hosted).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", hosted.ID).Delete(&models.Runner{}) })
	f.keys["hosted"] = &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindHosted, Scopes: models.StringArray{"runner:" + hosted.ID.String() + ":heartbeat", "runner:" + hosted.ID.String() + ":jobs"}}

	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db: f.db, apiKeyService: svc, runnerRepo: repository.NewRunnerRepository(f.db),
		jobExecRepo: repository.NewRunnerJobExecutionRepository(f.db), ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		cryptoService: cs,
	}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.GET("/jobs/:id/pull-credential", middleware.RequireRunnerToken(), h.GetJobPullCredential)
	})
	return &pullCredentialFixture{agentPrepFixture: f, r: r, svc: svc, cs: cs, hosted: hosted}
}

// seedImage stores a run image of organization A on registry.example.com, pulled with a registry
// credential holding password when withCredential is set.
func (f *pullCredentialFixture) seedImage(t *testing.T, withCredential bool, password string) (*models.RunImage, *models.AnsibleCredential) {
	t.Helper()
	return f.seedImageAs(t, uuid.New(), withCredential, password)
}

func (f *pullCredentialFixture) seedImageAs(t *testing.T, id uuid.UUID, withCredential bool, password string) (*models.RunImage, *models.AnsibleCredential) {
	t.Helper()
	sfx := uuid.NewString()[:8]
	img := &models.RunImage{ID: id, OrganizationID: f.orgA, Name: "pullcred-img-" + sfx, Kind: models.RunImageKindTofu, Image: "registry.example.com/acme/tofu:1." + sfx}
	var cred *models.AnsibleCredential
	if withCredential {
		enc, err := f.cs.Encrypt(password)
		if err != nil {
			t.Fatal(err)
		}
		cred = &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgA, Name: "pullcred-" + sfx, Type: models.CredentialTypeRegistry, Username: "robot", Password: enc}
		if err := f.db.Create(cred).Error; err != nil {
			t.Fatal(err)
		}
		img.RegistryCredentialID = &cred.ID
		t.Cleanup(func() { f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{}) })
	}
	if err := f.db.Create(img).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", img.ID).Delete(&models.RunImage{}) })
	return img, cred
}

// pull asks for the pull credential of jobID's attempt with key.
func (f *pullCredentialFixture) pull(t *testing.T, key, jobID string, attempt int) (int, runnercontract.PullCredential) {
	t.Helper()
	rec := runnerDo(t, f.r, key, http.MethodGet, "/api/v2/runner/jobs/"+jobID+"/pull-credential?attempt="+strconv.Itoa(attempt), nil)
	var pc runnercontract.PullCredential
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &pc); err != nil {
			t.Fatalf("decoding the pull credential: %v (%s)", err, rec.Body.String())
		}
	}
	return rec.Code, pc
}

// imageRun seeds a run of organization A claimed by assignee, whose workspace runs img.
func (f *pullCredentialFixture) imageRun(t *testing.T, assignee *models.Runner, img *models.RunImage) *models.Run {
	t.Helper()
	run := f.seedRun(t, assignee)
	if img != nil {
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_image_id", img.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	return run
}

// admit mints the first job token of run's attempt as assignee's launcher, which records the
// attempt's decision and run image.
func (f *pullCredentialFixture) admit(t *testing.T, key, runID, name string) {
	t.Helper()
	if code, _ := f.mintJobToken(t, f.r, f.svc, key, runID, name); code != http.StatusOK {
		t.Fatalf("minting the first job token of %s: %d", runID, code)
	}
}

// rowState is what a pull-credential request must not change: the run row and the row counts.
type rowState struct {
	updated            time.Time
	keys, runs, images int64
}

func (f *pullCredentialFixture) rows(t *testing.T, runID string) rowState {
	t.Helper()
	var run models.Run
	if err := f.db.Select("id", "updated_at").First(&run, "id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	s := rowState{updated: run.UpdatedAt}
	f.db.Model(&models.APIKey{}).Count(&s.keys)
	f.db.Model(&models.Run{}).Count(&s.runs)
	f.db.Model(&models.RunImage{}).Count(&s.images)
	return s
}

func TestPullCredential_TheAdmittedLauncherGetsTheRecordedImagesCredential(t *testing.T) {
	// The no-write check counts whole tables, so give this test its own database.
	db := testschema.Throwaway(t, "sw_pull_counter_", nil)
	f := setupPullCredentialFixtureWith(t, setupAgentPrepFixtureWith(t, db))
	img, _ := f.seedImage(t, true, "s3cret-registry-password")
	run := f.imageRun(t, f.runnerA1, img)
	f.admit(t, "a1", run.ID, "job")

	before := f.rows(t, run.ID)
	code, pc := f.pull(t, "a1", run.ID, run.Attempt)
	if code != http.StatusOK {
		t.Fatalf("pull credential for the admitted launcher: status %d, want 200", code)
	}
	if pc.Registry != "registry.example.com" || pc.Username != "robot" || pc.Password != "s3cret-registry-password" {
		t.Errorf("pull credential = %+v, want registry.example.com robot and the decrypted password", pc)
	}
	if after := f.rows(t, run.ID); after != before {
		t.Errorf("the request wrote: rows %+v, want %+v", after, before)
	}

	// The image setting changes after admission: the attempt keeps the image it was given.
	other, _ := f.seedImage(t, true, "other-password")
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_image_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}
	if code, pc := f.pull(t, "a1", run.ID, run.Attempt); code != http.StatusOK || pc.Password != "s3cret-registry-password" {
		t.Errorf("after the image setting changed: status %d %+v, want the recorded image's credential", code, pc)
	}
}

func TestPullCredential_RefusedWithoutAnAdmittedCurrentAttempt(t *testing.T) {
	f := setupPullCredentialFixture(t)
	img, _ := f.seedImage(t, true, "s3cret")
	run := f.imageRun(t, f.runnerA1, img)
	// The claim's second attempt, so the previous attempt number is a real one.
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("attempt", 2).Error; err != nil {
		t.Fatal(err)
	}
	run.Attempt = 2

	// The launcher key before admission.
	rec := runnerDo(t, f.r, "a1", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/pull-credential?attempt="+strconv.Itoa(run.Attempt), nil)
	if rec.Code != http.StatusConflict || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
		t.Errorf("before admission: %d %s, want 409 job-terminal", rec.Code, rec.Body.String())
	}

	f.admit(t, "a1", run.ID, "job")
	// The attempt's job token: the route takes a launcher key.
	if code, pc := f.pull(t, "job", run.ID, run.Attempt); code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Errorf("with the executor's job token: status %d (%+v), want 401 or 403", code, pc)
	}
	// A previous attempt number.
	rec = runnerDo(t, f.r, "a1", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/pull-credential?attempt="+strconv.Itoa(run.Attempt-1), nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal {
		t.Errorf("a stale attempt: %d %s, want 403 job-terminal", rec.Code, rec.Body.String())
	}
	// Another organization's launcher, and another launcher of the pool that holds no claim.
	for _, key := range []string{"b1", "a2"} {
		if code, pc := f.pull(t, key, run.ID, run.Attempt); code != http.StatusForbidden {
			t.Errorf("launcher %s: status %d (%+v), want 403", key, code, pc)
		}
	}
}

func TestPullCredential_RefusesUnreadablePassword(t *testing.T) {
	f := setupPullCredentialFixtureWith(t, setupAgentPrepFixture(t))
	img, cred := f.seedImage(t, true, "original")
	if err := f.db.Model(cred).Update("password", "sw1:12345678:unreadable").Error; err != nil {
		t.Fatal(err)
	}
	run := f.imageRun(t, f.runnerA1, img)
	f.admit(t, "a1", run.ID, "job")
	if code, _ := f.pull(t, "a1", run.ID, run.Attempt); code != http.StatusConflict {
		t.Fatalf("pull credential returned %d for an unreadable password, want 409", code)
	}
}

func TestPullCredential_RefusedToAJobToken(t *testing.T) {
	f := setupPullCredentialFixture(t)
	img, _ := f.seedImage(t, true, "s3cret")
	run := f.imageRun(t, f.runnerA1, img)
	f.admit(t, "a1", run.ID, "job")
	if code, pc := f.pull(t, "job", run.ID, run.Attempt); code != http.StatusForbidden {
		t.Errorf("pull credential with a job token: status %d (%+v), want 403", code, pc)
	}
}

func TestPullCredential_HostedLauncherHoldingTheClaim(t *testing.T) {
	f := setupPullCredentialFixture(t)
	img, _ := f.seedImage(t, true, "s3cret-hosted")
	run := f.imageRun(t, f.hosted, img)
	// The run waits on organization A's hosted pool, which the hosted launcher serves.
	var hostedPool models.AgentPool
	if err := f.db.First(&hostedPool, "organization_id = ? AND kind = ?", f.orgA, models.AgentPoolKindHosted).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("agent_pool_id", hostedPool.ID).Error; err != nil {
		t.Fatal(err)
	}
	f.admit(t, "hosted", run.ID, "hosted-job")
	if code, pc := f.pull(t, "hosted", run.ID, run.Attempt); code != http.StatusOK || pc.Password != "s3cret-hosted" {
		t.Fatalf("pull credential for the hosted launcher holding the run: status %d %+v, want 200 with the password", code, pc)
	}
	// Once the run is finished its attempt is no longer current.
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("status", models.RunStatusApplied).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.pull(t, "hosted", run.ID, run.Attempt); code != http.StatusForbidden {
		t.Errorf("after the run finished: status %d, want 403", code)
	}
}

func TestPullCredential_NoRecordedImageOrCredentialIsNotFound(t *testing.T) {
	f := setupPullCredentialFixture(t)

	platform := f.imageRun(t, f.runnerA1, nil)
	f.admit(t, "a1", platform.ID, "platform-job")
	if code, _ := f.pull(t, "a1", platform.ID, platform.Attempt); code != http.StatusNotFound {
		t.Errorf("an attempt on the platform image: status %d, want 404", code)
	}

	bare, _ := f.seedImage(t, false, "")
	bareRun := f.imageRun(t, f.runnerA1, bare)
	f.admit(t, "a1", bareRun.ID, "bare-job")
	if code, _ := f.pull(t, "a1", bareRun.ID, bareRun.Attempt); code != http.StatusNotFound {
		t.Errorf("an image pulled without a credential: status %d, want 404", code)
	}

	img, cred := f.seedImage(t, true, "s3cret")
	goneRun := f.imageRun(t, f.runnerA1, img)
	f.admit(t, "a1", goneRun.ID, "gone-job")
	if err := f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.pull(t, "a1", goneRun.ID, goneRun.Attempt); code != http.StatusNotFound {
		t.Errorf("an image whose credential was deleted: status %d, want 404", code)
	}
}
