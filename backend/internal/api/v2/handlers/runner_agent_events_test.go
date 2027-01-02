// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for POST /api/v2/runner/jobs/:id/events, the channel a self-hosted
// Ansible agent uses to record the job events the platform runner writes straight to
// the database (Galaxy install progress, the playbook source banner).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is
// created under a unique name and removed by primary key, so a run against a database
// that holds real data leaves it untouched. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRunnerJobEvents

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// agentPrepFixture is the tenant graph the runner playbook-preparation endpoints bind
// against: organization A with a project, an inventory, a VCS connection and two agent
// pools, and organization B with one pool. Runners: a1 and a2 share pool A, a3 sits in
// organization A's other pool, b1 belongs to organization B.
type agentPrepFixture struct {
	db        *gorm.DB
	orgA      uuid.UUID
	projectA  uuid.UUID
	poolA     uuid.UUID
	inventory uuid.UUID
	vcsConn   uuid.UUID
	runnerA1  *models.Runner
	runnerA2  *models.Runner
	runnerA3  *models.Runner
	runnerB1  *models.Runner
	// keys maps the X-Test-Key header value to the API key the request authenticates
	// with: one runner-scoped token per runner plus "org", an org-scoped registration key.
	keys map[string]*models.APIKey
	// jobDataStore is the object store jobDataRouter's handler writes logs and snapshots to.
	jobDataStore *snapshotStore
	// heldJobs, when set before jobDataRouter, is told of finished jobs' templates.
	heldJobs heldJobReleaser
}

// runnerTokenFor is the launcher token registration issues to r: its runner scopes, its
// organization and, as the mark of registration's permission check, its pool.
func runnerTokenFor(r *models.Runner) *models.APIKey {
	return &models.APIKey{
		Scopes:         models.StringArray{"runner:" + r.ID.String() + ":heartbeat", "runner:" + r.ID.String() + ":jobs"},
		OrganizationID: r.OrganizationID,
		AgentPoolID:    r.AgentPoolID,
	}
}

func setupAgentPrepFixture(t *testing.T) *agentPrepFixture {
	t.Helper()
	return setupAgentPrepFixtureWith(t, setupAuthzTestDB(t)) // shared helper in authz_matrix_test.go; migrates the full model set
}

// setupAgentPrepFixtureWith seeds the fixture into db, for a test that needs a database of its own (one
// whose audit tables are migrated, say).
func setupAgentPrepFixtureWith(t *testing.T, db *gorm.DB) *agentPrepFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "agentprep-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "agentprep-b-" + sfx}
	projA := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "agentprep-proj-" + sfx}
	poolA := &models.AgentPool{ID: uuid.New(), OrganizationID: orgA.ID, Name: "agentprep-pool-a-" + sfx}
	poolA2 := &models.AgentPool{ID: uuid.New(), OrganizationID: orgA.ID, Name: "agentprep-pool-a2-" + sfx}
	poolB := &models.AgentPool{ID: uuid.New(), OrganizationID: orgB.ID, Name: "agentprep-pool-b-" + sfx}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: orgA.ID, Name: "agentprep-inv-" + sfx, Type: models.InventoryTypeStatic}
	// GitLab is the provider whose token and clone URL need no network: the token is
	// the stored one and the URL is built from it.
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: orgA.ID, Provider: models.VCSProviderGitLab, AccessToken: "glpat-" + sfx, AccountName: "agentprep-" + sfx}

	// The runner monitor's tests run beside these on the same database, some with their clock moved
	// ahead, and settle the work of every launcher whose heartbeat is missing or old. This one is
	// neither for as long as a test takes.
	heartbeat := time.Now().Add(24 * time.Hour)
	runner := func(org, pool uuid.UUID, name string) *models.Runner {
		return &models.Runner{ID: uuid.New(), OrganizationID: new(org), AgentPoolID: new(pool), Name: name + "-" + sfx, Status: models.RunnerStatusOnline, AnsibleVersion: "2.16.0", MaxConcurrentJobs: 1, LastHeartbeatAt: &heartbeat}
	}
	a1 := runner(orgA.ID, poolA.ID, "agentprep-a1")
	a2 := runner(orgA.ID, poolA.ID, "agentprep-a2")
	a3 := runner(orgA.ID, poolA2.ID, "agentprep-a3")
	b1 := runner(orgB.ID, poolB.ID, "agentprep-b1")

	// Organization A's hosted pool, where its syncs are created (#933, D2).
	hostedA := models.NewHostedPool(orgA.ID)
	for _, obj := range []any{orgA, orgB, projA, poolA, poolA2, poolB, hostedA, inv, conn, a1, a2, a3, b1} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seeding %T: %v", obj, err)
		}
	}
	// The pools let project A use them, so its Ansible jobs are admitted at their first job token (#1377).
	for _, pool := range []uuid.UUID{poolA.ID, poolA2.ID} {
		if err := db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?)", pool, projA.ID).Error; err != nil {
			t.Fatalf("granting project A pool %s: %v", pool, err)
		}
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id IN ?", []uuid.UUID{poolA.ID, poolA2.ID})
		db.Where("id IN ?", []uuid.UUID{a1.ID, a2.ID, a3.ID, b1.ID}).Delete(&models.Runner{})
		db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.WorkItem{})
		db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
		db.Where("organization_id IN ? AND kind = ?", []uuid.UUID{orgA.ID, orgB.ID}, models.AgentPoolKindHosted).Delete(&models.AgentPool{})
		db.Where("id IN ?", []uuid.UUID{poolA.ID, poolA2.ID, poolB.ID}).Delete(&models.AgentPool{})
		db.Where("id = ?", projA.ID).Delete(&models.Project{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
	})

	cleanupUsageExecutions(t, db, orgA.ID, orgB.ID)

	return &agentPrepFixture{
		db: db, orgA: orgA.ID, projectA: projA.ID, poolA: poolA.ID, inventory: inv.ID, vcsConn: conn.ID,
		runnerA1: a1, runnerA2: a2, runnerA3: a3, runnerB1: b1,
		keys: map[string]*models.APIKey{
			"a1": runnerTokenFor(a1), "a2": runnerTokenFor(a2), "a3": runnerTokenFor(a3), "b1": runnerTokenFor(b1),
			"org": {Scopes: models.StringArray{"org:" + orgA.ID.String() + ":runner:register"}, OrganizationID: &orgA.ID},
		},
	}
}

func cleanupUsageExecutions(t *testing.T, db *gorm.DB, orgIDs ...uuid.UUID) {
	t.Helper()
	t.Cleanup(func() {
		if err := db.Delete(&models.UsageExecution{}, "organization_id IN ?", orgIDs).Error; err != nil {
			t.Error(err)
		}
	})
}

// allowProjectOn lets a project use pool, as an operator grant does, so an Ansible job of the project
// seeded on the pool is admitted at its first job token (#1377). The grant is removed when the test ends.
func allowProjectOn(t *testing.T, db *gorm.DB, pool, project uuid.UUID) {
	t.Helper()
	if err := db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?) ON CONFLICT DO NOTHING", pool, project).Error; err != nil {
		t.Fatalf("granting project %s the pool: %v", project, err)
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", pool, project)
	})
}

// allowWorkspace lets workspace ws use pool, as an operator grant does, so a run of ws seeded on the
// pool is admitted at its first job token (#1276, D1). The grant is removed when the test ends.
func allowWorkspace(t *testing.T, db *gorm.DB, pool uuid.UUID, ws string) {
	t.Helper()
	if err := db.Exec("INSERT INTO agent_pool_allowed_workspaces (agent_pool_id, workspace_id) VALUES (?, ?) ON CONFLICT DO NOTHING", pool, ws).Error; err != nil {
		t.Fatalf("granting workspace %s the pool: %v", ws, err)
	}
	t.Cleanup(func() {
		db.Exec("DELETE FROM agent_pool_allowed_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", pool, ws)
	})
}

// organizationWidePool makes pool available to the whole organization, so an organization-scoped
// inventory's sync placed on it is admitted (#1276, D1). It is narrowed again when the test ends.
func organizationWidePool(t *testing.T, db *gorm.DB, pool uuid.UUID) {
	t.Helper()
	if err := db.Model(&models.AgentPool{}).Where("id = ?", pool).Update("organization_scoped", true).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Model(&models.AgentPool{}).Where("id = ?", pool).Update("organization_scoped", false) })
}

// seedJob inserts a job in organization A's pool A. playbookID may be nil (ad hoc
// shape); assignee, when set, is the runner the job is reserved by.
func (f *agentPrepFixture) seedJob(t *testing.T, playbookID *uuid.UUID, assignee *models.Runner) *models.AnsibleJob {
	t.Helper()
	job := &models.AnsibleJob{
		ID:          uuid.New(),
		ProjectID:   f.projectA,
		PlaybookID:  playbookID,
		InventoryID: f.inventory,
		Status:      models.AnsibleJobStatusPending,
		AgentPoolID: &f.poolA,
	}
	if assignee != nil {
		job.RunnerID = &assignee.ID
		job.Status = models.AnsibleJobStatusRunning
	}
	if err := f.db.Create(job).Error; err != nil {
		t.Fatalf("seeding job: %v", err)
	}
	t.Cleanup(func() {
		f.db.Where("job_id = ?", job.ID).Delete(&models.AnsibleJobEvent{})
		f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{})
	})
	return job
}

// router builds the runner test chain: optional middleware, a stand-in for
// AuthMiddleware (the X-Test-Key header selects the API key), the real RunnerAuth,
// then the routes register adds. Socket fixtures install their read policy before auth.
func (f *agentPrepFixture) router(register func(authed *gin.RouterGroup), beforeAuth ...gin.HandlerFunc) *gin.Engine {
	r := gin.New()
	r.Use(beforeAuth...)
	r.Use(func(c *gin.Context) {
		if key := f.keys[c.GetHeader("X-Test-Key")]; key != nil {
			c.Set("auth_method", "api_key")
			c.Set("api_key", key)
		}
		c.Next()
	})
	authed := r.Group("/api/v2/runner")
	authed.Use(middleware.RunnerAuth(repository.NewRunnerRepository(f.db), nil))
	register(authed)
	return r
}

func (f *agentPrepFixture) eventsRouter() *gin.Engine {
	h := &RunnerAgentHandler{db: f.db, ansibleJobRepo: repository.NewAnsibleJobRepository(f.db)}
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/events", middleware.MaxBodyBytes(1<<20), h.JobEvents)
	})
}

func postJobEvent(t *testing.T, r *gin.Engine, key string, jobID uuid.UUID, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encoding request body: %v", err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+jobID.String()+"/events", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Key", key)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func (f *agentPrepFixture) jobEvents(t *testing.T, jobID uuid.UUID) []models.AnsibleJobEvent {
	t.Helper()
	var events []models.AnsibleJobEvent
	if err := f.db.Where("job_id = ?", jobID).Order("counter ASC").Find(&events).Error; err != nil {
		t.Fatalf("loading job events: %v", err)
	}
	return events
}

func TestRunnerJobEvents_StoresEventWithNextCounter(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := f.eventsRouter()
	job := f.seedJob(t, nil, f.runnerA1)

	// An event already streamed for the job: the posted events must continue its
	// sequence so they interleave correctly with the playbook's own output.
	prior := &models.AnsibleJobEvent{JobID: job.ID, Event: "runner_output", Stdout: "earlier line"}
	if err := repository.NewAnsibleJobRepository(f.db).CreateEventNextCounter(prior); err != nil {
		t.Fatalf("seeding prior event: %v", err)
	}

	posts := []JobEventRequest{
		{Event: "galaxy_cache_seeded", Task: "Galaxy cache reused", Stdout: "Seeded the Galaxy staging directory from the project's warm cache (collections)\n"},
		{Event: "credential_defaults", Task: "Machine credential", Stdout: "Defaults from the machine credential: become user app.\n"},
		{Event: "galaxy_install", Task: "Installing Galaxy Requirements", Stdout: "Installing collections/roles from requirements.yml\n"},
		{Event: "galaxy_install_failed", Task: "Galaxy Installation Failed", Stderr: "ERROR! could not resolve\n", Failed: true},
		{Event: "galaxy_install_complete", Task: "Galaxy Requirements Installed", Stdout: "Nothing to do.\n"},
		{Event: "playbook_source", Task: "Playbook source", Stdout: "Source: cached snapshot\n"},
		{Event: "ansible_cfg", Task: "Ansible configuration", Stdout: "ansible.cfg: none\n"},
		{Event: "galaxy_servers", Task: "Galaxy servers", Stdout: "Galaxy servers from the project's stored file: hub\n"},
		{Event: "workload_identity", Task: "Workload identity", Stdout: "Warning: continuing without a Vault token\n"},
	}
	for _, p := range posts {
		if rec := postJobEvent(t, r, "a1", job.ID, p); rec.Code != http.StatusOK {
			t.Fatalf("POST %s: status = %d, want 200 (body %s)", p.Event, rec.Code, rec.Body.String())
		}
	}

	events := f.jobEvents(t, job.ID)
	if len(events) != len(posts)+1 {
		t.Fatalf("stored %d events, want %d", len(events), len(posts)+1)
	}
	for i, want := range posts {
		got := events[i+1]
		if got.Event != want.Event || got.Task != want.Task || got.Stdout != want.Stdout || got.Stderr != want.Stderr || got.Failed != want.Failed {
			t.Errorf("event %d = {event:%q task:%q stdout:%q stderr:%q failed:%v}, want %+v", i, got.Event, got.Task, got.Stdout, got.Stderr, got.Failed, want)
		}
		if wantCounter := prior.Counter + i + 1; got.Counter != wantCounter {
			t.Errorf("event %d counter = %d, want %d (the job's next counter)", i, got.Counter, wantCounter)
		}
		if got.Timestamp.IsZero() {
			t.Errorf("event %d has no timestamp", i)
		}
	}
}

func TestRunnerJobEvents_RejectsEventOutsideAllowlist(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := f.eventsRouter()
	job := f.seedJob(t, nil, f.runnerA1)

	// These are the rows that drive host counters and the task tree; an agent must not
	// be able to forge them through the control-event channel.
	for _, event := range []string{"runner_on_ok", "runner_on_failed", "v2_playbook_on_stats", "runner_output", "something_else", ""} {
		t.Run("event="+event, func(t *testing.T) {
			rec := postJobEvent(t, r, "a1", job.ID, map[string]any{"event": event, "stdout": "forged"})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
			}
		})
	}
	if events := f.jobEvents(t, job.ID); len(events) != 0 {
		t.Errorf("stored %d events after only rejected posts, want none", len(events))
	}
}

func TestRunnerJobEvents_OnlyTheAssignedRunnerMayPost(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := f.eventsRouter()
	assigned := f.seedJob(t, nil, f.runnerA1)
	unassigned := f.seedJob(t, nil, nil)
	body := JobEventRequest{Event: "galaxy_install", Stdout: "Installing\n"}

	tests := []struct {
		name string
		key  string
		job  *models.AnsibleJob
		want int
	}{
		{"assigned runner", "a1", assigned, http.StatusOK},
		{"same pool, not the assignee", "a2", assigned, http.StatusForbidden},
		{"same organization, another pool", "a3", assigned, http.StatusForbidden},
		{"another organization", "b1", assigned, http.StatusForbidden},
		{"job not yet assigned to anyone", "a1", unassigned, http.StatusForbidden},
		{"org-scoped key that is not a runner token", "org", assigned, http.StatusForbidden},
		{"no API key", "", assigned, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postJobEvent(t, r, tt.key, tt.job.ID, body)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
	if events := f.jobEvents(t, assigned.ID); len(events) != 1 {
		t.Errorf("assigned job has %d events, want exactly the assignee's one", len(events))
	}
	if events := f.jobEvents(t, unassigned.ID); len(events) != 0 {
		t.Errorf("unassigned job has %d events, want none", len(events))
	}
}

func TestRunnerJobEvents_RejectsOversizedBody(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := f.eventsRouter()
	job := f.seedJob(t, nil, f.runnerA1)

	rec := postJobEvent(t, r, "a1", job.ID, JobEventRequest{Event: "galaxy_install_complete", Stdout: strings.Repeat("x", 1<<20+1)})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413 for a body over the 1 MiB cap (body %.120s)", rec.Code, rec.Body.String())
	}
	if events := f.jobEvents(t, job.ID); len(events) != 0 {
		t.Errorf("stored %d events from an oversized post, want none", len(events))
	}
}

// TestRunnerJobOutput_PhaseStateUpserted pins the typed phase_state event of the output channel
// (#933, D2, AC8): the executor streams per-resource progress and the API upserts the run's
// RunPhaseState row, so the per-resource view is the same on every placement.
func TestRunnerJobOutput_PhaseStateUpserted(t *testing.T) {
	f := setupAgentPrepFixture(t)
	h := &RunnerAgentHandler{db: f.db}
	r := f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/output", h.JobOutput)
	})
	run := f.seedRun(t, f.runnerA1)
	t.Cleanup(func() { f.db.Where("run_id = ?", run.ID).Delete(&models.RunPhaseState{}) })

	post := func(status string, completed int) {
		t.Helper()
		body := map[string]any{
			"runner_id": f.runnerA1.ID.String(),
			"stream":    "apply",
			"phase_state": map[string]any{
				"phase": "apply",
				"resources": []map[string]any{
					{"address": "null_resource.a", "status": status, "action": "create"},
				},
				"summary": map[string]any{"additions": 1, "total": 1, "failed": 0, "changes": 0, "destructions": 0, "replace": 0, "completed": completed},
			},
		}
		if rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", body); rec.Code != http.StatusOK {
			t.Fatalf("output with a phase_state event: %d (%s)", rec.Code, rec.Body.String())
		}
	}
	post("applying", 0)
	post("completed", 1)

	var rows []models.RunPhaseState
	if err := f.db.Where("run_id = ?", run.ID).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Phase != "apply" || len(rows[0].Resources) != 1 || rows[0].Resources[0].Status != "completed" {
		t.Fatalf("phase state rows = %+v, want one apply row with the resource completed", rows)
	}
}

// The files of a job's secrets are removed when its play has ended, so what went wrong there is told by a job
// that may be canceled already. The event is stored and changes nothing about how the job ended.
func TestRunnerJobEvents_SecretCleanupFailed(t *testing.T) {
	warning := JobEventRequest{Event: "secret_cleanup_failed", Task: "Secret files", Stderr: "The files with the job's secrets could not all be removed\n"}
	for _, tc := range []struct {
		name, reported string
		canceled       bool
		want           models.AnsibleJobStatus
	}{
		{"a job that completed", "completed", false, models.AnsibleJobStatusSuccessful},
		{"a job that failed", "failed", false, models.AnsibleJobStatusFailed},
		{"a canceled job", "canceled", true, models.AnsibleJobStatusCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r, svc := f.jobTokenRouter()
			job := f.runningJob(t, f.poolA, f.runnerA1)
			if err := f.db.Create(&models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
			if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
				t.Fatalf("minting the job token = %d", code)
			}
			if tc.canceled {
				if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("status", models.AnsibleJobStatusCanceled).Error; err != nil {
					t.Fatal(err)
				}
			}
			path := "/api/v2/runner/jobs/" + job.ID.String()
			if rec := runnerDo(t, r, "job", http.MethodPost, path+"/events", warning); rec.Code != http.StatusOK {
				t.Fatalf("the event: %d %s, want 200", rec.Code, rec.Body)
			}
			if rec := runnerDo(t, r, "job", http.MethodPost, path+"/complete", JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: tc.reported, ErrorMessage: warning.Stderr}); rec.Code != http.StatusOK {
				t.Fatalf("the completion: %d %s, want 200", rec.Code, rec.Body)
			}
			var ended models.AnsibleJob
			if err := f.db.First(&ended, "id = ?", job.ID).Error; err != nil {
				t.Fatal(err)
			}
			if ended.Status != tc.want || ended.HasWarnings {
				t.Errorf("the job ended %s (warnings %t), want %s", ended.Status, ended.HasWarnings, tc.want)
			}
			if !slices.ContainsFunc(f.jobEvents(t, job.ID), func(e models.AnsibleJobEvent) bool {
				return e.Event == warning.Event && e.Stderr == warning.Stderr && !e.Failed
			}) {
				t.Error("the warning is not among the job's events")
			}
		})
	}
}

// A large number in a task's result is the same in the stored event as in the line the play printed, and the
// recap is still counted on the job.
func TestRunnerJobOutput_KeepsNumbersAsWritten(t *testing.T) {
	f := setupWorkItemRunner(t)
	r, svc := f.jobTokenRouter()
	job := f.runningJob(t, f.poolA, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("minting the job token = %d", code)
	}
	const result = `{"_event":"v2_runner_on_ok","hosts":{"web":{"account":1234567890123456789,"ratio":0.1}}}`
	for _, line := range []string{result, `{"_event":"v2_playbook_on_stats","stats":{"web":{"ok":3,"changed":2,"failures":0}}}`} {
		if rec := runnerDo(t, r, "job", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/output", map[string]any{"runner_id": f.runnerA1.ID.String(), "output": line, "stream": "stdout"}); rec.Code != http.StatusOK {
			t.Fatalf("the output: %d %s, want 200", rec.Code, rec.Body)
		}
	}
	var account, ratio string
	if err := f.db.Raw(`SELECT event_data #>> '{hosts,web,account}', event_data #>> '{hosts,web,ratio}' FROM ansible_job_events WHERE job_id = ? AND host = 'web'`, job.ID).
		Row().Scan(&account, &ratio); err != nil {
		t.Fatal(err)
	}
	if account != "1234567890123456789" || ratio != "0.1" {
		t.Errorf("stored %s and %s, want the numbers of %s", account, ratio, result)
	}
	var counted models.AnsibleJob
	if err := f.db.First(&counted, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if counted.HostsTotal != 1 || counted.HostsOk != 3 || counted.HostsChanged != 2 {
		t.Errorf("the recap counts %d hosts, %d ok and %d changed, want 1, 3 and 2", counted.HostsTotal, counted.HostsOk, counted.HostsChanged)
	}
}

func TestRunnerJobOutput_ProjectsOnlyAllowedTaskText(t *testing.T) {
	f := setupWorkItemRunner(t)
	runnerRouter, keys := f.jobTokenRouter()
	job := f.runningJob(t, f.poolA, f.runnerA1)
	code, _ := f.mintJobToken(t, runnerRouter, keys, "a1", job.ID.String(), "job")
	require.Equal(t, http.StatusOK, code)

	cases := []struct {
		name, line, want string
	}{
		{
			name: "rejected callback",
			line: `{"_event":"v2_runner_on_ok","result":{"number":1e999,"private":"synthetic-canary"}}`,
			want: "[output not shown: this line is not a structured event; it is in the job's raw output]",
		},
		{
			name: "loop results",
			line: `{"_event":"v2_runner_on_ok","hosts":{"web":{"msg":"Loop completed","results":[{"stdout_lines":["first","second"],"stderr":"warning","item":"synthetic-canary"},{"stdout":"synthetic-canary","censored":"hidden"},{"_ansible_no_log":true,"stdout":"synthetic-canary"}]}}}`,
			want: "Loop completed\nfirst\nsecond\nwarning\nhidden",
		},
	}

	user := &models.User{ID: uuid.New(), Email: uuid.NewString() + "@example.test"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	member := &models.OrganizationMember{OrganizationID: f.orgA, UserID: user.ID}
	teamMember := &models.TeamMember{TeamID: team.ID, UserID: user.ID}
	for _, row := range []any{user, team, member, teamMember} {
		require.NoError(t, f.db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(row).Error) })
	}
	projects := repository.NewProjectRepository(f.db)
	permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), projects)
	jobs := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), nil, nil, nil, projects, nil)
	reader := ansible.NewJobHandler(jobs, projects, nil, nil, auth.NewService(repository.NewUserRepository(f.db)), permissions)
	readRouter := gin.New()
	readRouter.GET("/jobs/:id/events", testUserAuth(), reader.GetEvents)

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := job.ID.String()
			report := runnerDo(t, runnerRouter, "job", http.MethodPost, "/api/v2/runner/jobs/"+id+"/output",
				JobOutputRequest{RunnerID: f.runnerA1.ID.String(), Output: tc.line, Stream: "stdout"})
			require.Equal(t, http.StatusOK, report.Code, report.Body.String())
			rec := authzRequest(t, readRouter, http.MethodGet, "/jobs/"+id+"/events?filter[counter]="+strconv.Itoa(i+1), user.ID, nil)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var doc struct {
				Data []struct {
					Attributes ansible.EventAttributes
				}
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))
			require.Len(t, doc.Data, 1)
			event := doc.Data[0].Attributes
			if i == 0 {
				require.Equal(t, "runner_output", event.EventType)
				require.Empty(t, event.EventData)
			}
			require.Equal(t, tc.line, strings.TrimSuffix(event.Stdout, "\n"))
			require.Equal(t, tc.want, event.TaskOutput)
		})
	}
}

func TestRunnerJobOutput_KeepsEventsWithLongNames(t *testing.T) {
	f := setupWorkItemRunner(t)
	r, svc := f.jobTokenRouter()
	job := f.runningJob(t, f.poolA, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("minting the job token = %d", code)
	}
	task := strings.Repeat("x", 501)
	play := strings.Repeat("é", 501)
	lines := []string{
		fmt.Sprintf(`{"_event":"v2_playbook_on_task_start","task":{"id":"task-1","name":%q},"play":{"name":%q}}`, task, play),
		fmt.Sprintf(`{"_event":"v2_runner_on_ok","task":{"id":"task-1","name":%q},"play":{"name":%q},"hosts":{"web":{"action":"ansible.builtin.debug","msg":"long-task-probe"}}}`, task, play),
		`{"_event":"v2_playbook_on_stats","stats":{"web":{"ok":1}}}`,
	}
	for _, line := range lines {
		rec := runnerDo(t, r, "job", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/output",
			map[string]any{"runner_id": f.runnerA1.ID.String(), "output": line, "stream": "stdout"})
		if rec.Code != http.StatusOK {
			t.Errorf("reporting callback output = %d (%s), want 200", rec.Code, rec.Body)
		}
	}
	var events []models.AnsibleJobEvent
	if err := f.db.Where("job_id = ?", job.ID).Order("counter").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("stored %d events, want task start, host result and recap", len(events))
	}
	for i, event := range events[:2] {
		if event.Stdout != lines[i]+"\n" || event.Task != task[:500] || event.Play != strings.Repeat("é", 500) {
			t.Errorf("event %d did not keep its callback line and bounded names", i)
		}
	}
	hosts, _ := events[1].EventData["hosts"].(map[string]any)
	result, _ := hosts["web"].(map[string]any)
	if events[1].Host != "web" || result["msg"] != "long-task-probe" {
		t.Errorf("stored host result = %v, want the web debug message", result)
	}
	repo := repository.NewAnsibleJobRepository(f.db)
	for _, filter := range []struct {
		task string
		want int64
	}{{task, 2}, {task[:500], 0}} {
		_, total, err := repo.ListEventsByJobFiltered(job.ID, repository.EventFilter{Task: filter.task}, 10, 0)
		if err != nil || total != filter.want {
			t.Errorf("filtering by a task name of length %d = %d events, %v, want %d", len(filter.task), total, err, filter.want)
		}
	}
}
