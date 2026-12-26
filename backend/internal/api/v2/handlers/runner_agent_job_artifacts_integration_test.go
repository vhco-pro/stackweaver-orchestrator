// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a play published with set_stats is kept on its job (#1629, D1 and D3): stored by the completion
// that the job's own token sends for its current attempt, shown on the job, and sealed when the play
// marked it as not to be logged.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestJobArtifacts_|TestJobCompletion_Artifacts'

//go:build integration

package handlers

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
)

// published are a play's artifacts as its executor sends them: compact, numbers as the play wrote them.
const published = `{"big":9007199254740993,"n":3,"nested":{"a":[1,{"b":true}]},"small":1e-7}`

// startClaimed gives a queued job to a launcher of pool A and starts its execution. The job token is
// then named key.
func (f *jobVariablesRun) startClaimed(t *testing.T, id uuid.UUID, launcher, key string) {
	t.Helper()
	f.claim(t, id, launcher, key)
	runner := map[string]*models.Runner{"a1": f.runnerA1, "a2": f.runnerA2}[launcher]
	f.db.Where("job_id = ?", id).Delete(&models.RunnerJobExecution{})
	execution := &models.RunnerJobExecution{RunnerID: runner.ID, JobType: models.JobTypeAnsibleJob, JobID: id, Status: models.JobExecutionStatusRunning}
	f.create(t, execution, func() { f.db.Where("job_id = ?", id).Delete(&models.RunnerJobExecution{}) })
}

// complete reports the job as completed with members beside the status, authenticated by key.
func (f *jobVariablesRun) complete(t *testing.T, id uuid.UUID, key string, members map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "completed"}
	maps.Copy(body, members)
	return runnerDo(t, f.runner, key, http.MethodPost, "/api/v2/runner/jobs/"+id.String()+"/complete", body)
}

// publish launches a job, runs it and completes it with artifacts.
func (f *jobVariablesRun) publish(t *testing.T, artifacts string) uuid.UUID {
	t.Helper()
	id, _ := f.launch(t, nil)
	f.startClaimed(t, id, "a1", "job-"+id.String())
	if rec := f.complete(t, id, "job-"+id.String(), map[string]any{"artifacts": json.RawMessage(artifacts)}); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	return id
}

// jobAttributes are the members of the job that its GET returns, undecoded.
func (f *jobVariablesRun) jobAttributes(t *testing.T, id uuid.UUID) map[string]json.RawMessage {
	t.Helper()
	rec := authzRequest(t, f.api, http.MethodGet, "/ansible/jobs/"+id.String(), f.ada, nil)
	var doc struct {
		Data struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("reading the job: %d, %v (%s)", rec.Code, err, rec.Body)
	}
	return doc.Data.Attributes
}

// wantArtifacts asserts the three members a job's GET returns.
func (f *jobVariablesRun) wantArtifacts(t *testing.T, id uuid.UUID, artifacts, hidden, dropped string) {
	t.Helper()
	got := f.jobAttributes(t, id)
	for name, want := range map[string]string{"artifacts": artifacts, "artifacts-hidden": hidden, "artifacts-dropped": dropped} {
		if string(got[name]) != want {
			t.Errorf("the job's %s is %s, want %s", name, got[name], want)
		}
	}
}

// droppedNotices are the job's output events that say its publication was not kept.
func (f *jobVariablesRun) droppedNotices(t *testing.T, id uuid.UUID) []string {
	t.Helper()
	var notices []string
	if err := f.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ? AND event = 'runner_output' AND stdout LIKE '%was not kept%'", id).Pluck("stdout", &notices).Error; err != nil {
		t.Fatal(err)
	}
	for i, notice := range notices {
		var ended bool
		if notices[i], ended = strings.CutSuffix(notice, "\n"); !ended {
			t.Errorf("%q does not end its line of the output", notice)
		}
	}
	return notices
}

func TestJobArtifacts_RoundTrip(t *testing.T) {
	f := setupJobVariablesRun(t)
	id := f.publish(t, published)
	f.wantArtifacts(t, id, published, "false", "false")
	if job := f.job(t, "id = ?", id); job.Status != models.AnsibleJobStatusSuccessful || len(job.SecretArtifacts) != 0 {
		t.Errorf("the job is %s with %d sealed artifacts, want successful with none", job.Status, len(job.SecretArtifacts))
	}

	quiet, _ := f.launch(t, nil)
	f.startClaimed(t, quiet, "a1", "quiet")
	f.wantArtifacts(t, quiet, "{}", "false", "false")
	if rec := f.complete(t, quiet, "quiet", nil); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	f.wantArtifacts(t, quiet, "{}", "false", "false")

	// A play that fails after it published has published all the same.
	failed, _ := f.launch(t, nil)
	f.startClaimed(t, failed, "a1", "failed")
	if rec := f.complete(t, failed, "failed", map[string]any{"status": "failed", "error_message": "exit status 2", "artifacts": json.RawMessage(published)}); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	f.wantArtifacts(t, failed, published, "false", "false")

	var org models.Organization
	if err := f.db.Take(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/organizations/" + org.Name + "/ansible/jobs",
		"/organizations/" + org.Name + "/ansible/jobs?filter[job-template-id]=" + f.template.ID.String(),
		"/projects/" + f.projectA.String() + "/ansible/jobs",
	} {
		rec := authzRequest(t, f.api, http.MethodGet, path, f.ada, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id.String()) {
			t.Errorf("%s = %d without the job: %s", path, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), `"artifacts`) || strings.Contains(rec.Body.String(), "9007199254740993") {
			t.Errorf("%s holds artifacts: %s", path, rec.Body)
		}
	}
}

func TestJobCompletion_ArtifactsOnlyFromTheJob(t *testing.T) {
	f := setupJobVariablesRun(t)
	body := map[string]any{"artifacts": json.RawMessage(published)}
	unstored := func(t *testing.T, id uuid.UUID) {
		t.Helper()
		if job := f.job(t, "id = ?", id); len(job.Artifacts) != 0 || len(job.SecretArtifacts) != 0 || job.ArtifactsDropped {
			t.Errorf("the job holds %v, %d sealed and dropped %v, want nothing", job.Artifacts, len(job.SecretArtifacts), job.ArtifactsDropped)
		}
	}

	t.Run("the launcher's key", func(t *testing.T) {
		id, _ := f.launch(t, nil)
		if claimed, err := repository.NewAnsibleJobRepository(f.db).ClaimForRunner(id, f.runnerA1.ID, settings.TimeoutLimits{}); err != nil || !claimed {
			t.Fatalf("claiming the job: %v, %v", claimed, err)
		}
		for name, members := range map[string]map[string]any{
			"completed":           {"artifacts": json.RawMessage(published), "attempt": 1},
			"failed at its start": {"artifacts": json.RawMessage(published), "attempt": 1, "status": "failed"},
			"dropped":             {"artifacts_dropped": 70000, "attempt": 1, "status": "failed"},
		} {
			if rec := f.complete(t, id, "a1", members); rec.Code != http.StatusBadRequest {
				t.Errorf("%s = %d, want 400 (%s)", name, rec.Code, rec.Body)
			}
		}
		unstored(t, id)
	})

	t.Run("another job's token", func(t *testing.T) {
		id, _ := f.launch(t, nil)
		other, _ := f.launch(t, nil)
		f.startClaimed(t, id, "a1", "own")
		f.startClaimed(t, other, "a1", "other")
		if rec := f.complete(t, id, "other", body); rec.Code != http.StatusForbidden {
			t.Errorf("status %d, want 403 (%s)", rec.Code, rec.Body)
		}
		unstored(t, id)
		unstored(t, other)
	})

	t.Run("an earlier attempt", func(t *testing.T) {
		id, _ := f.launch(t, nil)
		f.startClaimed(t, id, "a1", "attempt-1")
		f.set(t, &models.AnsibleJob{}, id, map[string]any{"status": models.AnsibleJobStatusPending, "runner_id": nil})
		f.startClaimed(t, id, "a1", "attempt-2")
		if rec := f.complete(t, id, "attempt-1", body); rec.Code == http.StatusOK {
			t.Errorf("attempt 1 completed attempt 2's job (%s)", rec.Body)
		}
		if rec := f.complete(t, id, "attempt-2", map[string]any{"attempt": 1, "artifacts": json.RawMessage(published)}); rec.Code != http.StatusBadRequest {
			t.Errorf("a completion that names attempt 1 = %d, want 400 (%s)", rec.Code, rec.Body)
		}
		unstored(t, id)
		if rec := f.complete(t, id, "attempt-2", body); rec.Code != http.StatusOK {
			t.Fatalf("completing attempt 2: %d (%s)", rec.Code, rec.Body)
		}
		f.wantArtifacts(t, id, published, "false", "false")
	})

	t.Run("a second completion", func(t *testing.T) {
		id := f.publish(t, published)
		before := f.job(t, "id = ?", id)
		for _, members := range []map[string]any{{"artifacts": json.RawMessage(`{"n":4}`)}, {"artifacts_dropped": 70000}, body} {
			if rec := f.complete(t, id, "job-"+id.String(), members); rec.Code != http.StatusForbidden {
				t.Errorf("a second completion = %d, want 403 (%s)", rec.Code, rec.Body)
			}
		}
		f.wantArtifacts(t, id, published, "false", "false")
		if after := f.job(t, "id = ?", id); !after.UpdatedAt.Equal(before.UpdatedAt) || len(f.droppedNotices(t, id)) != 0 {
			t.Errorf("the job was written again at %s, or says that something was not kept", after.UpdatedAt)
		}
	})

	t.Run("a dropped publication reported twice", func(t *testing.T) {
		id, _ := f.launch(t, nil)
		f.startClaimed(t, id, "a1", "dropped")
		for i, want := range []int{http.StatusOK, http.StatusForbidden} {
			if rec := f.complete(t, id, "dropped", map[string]any{"artifacts_dropped": 71680}); rec.Code != want {
				t.Errorf("completion %d = %d, want %d (%s)", i+1, rec.Code, want, rec.Body)
			}
		}
		if notices := f.droppedNotices(t, id); len(notices) != 1 {
			t.Errorf("the job says %q, want one sentence", notices)
		}
	})

	t.Run("a canceled job", func(t *testing.T) {
		id, _ := f.launch(t, nil)
		f.startClaimed(t, id, "a1", "canceled")
		f.set(t, &models.AnsibleJob{}, id, map[string]any{"status": models.AnsibleJobStatusCanceled})
		if rec := f.complete(t, id, "canceled", body); rec.Code != http.StatusOK {
			t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
		}
		unstored(t, id)
	})
}

// TestJobArtifacts_Dropped is the handler half of AC-05: what the executor reports as dropped, and what
// reaches the API past the executor's own check.
func TestJobArtifacts_Dropped(t *testing.T) {
	f := setupJobVariablesRun(t)
	deep := strings.Repeat(`{"a":`, 17) + "1" + strings.Repeat("}", 17)
	for name, tc := range map[string]struct {
		members map[string]any
		size    string
	}{
		"reported by the executor": {map[string]any{"artifacts_dropped": 71680}, "70 KiB"},
		"too large":                {map[string]any{"artifacts": map[string]any{"blob": strings.Repeat("x", 70<<10-len(`{"blob":""}`))}}, "70 KiB"},
		"nested too deep":          {map[string]any{"artifacts": json.RawMessage(deep)}, "103 bytes"},
		"no object":                {map[string]any{"artifacts": []int{1}}, "3 bytes"},
		"null":                     {map[string]any{"artifacts": nil}, "4 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			id, _ := f.launch(t, nil)
			f.startClaimed(t, id, "a1", "job-"+id.String())
			if rec := f.complete(t, id, "job-"+id.String(), tc.members); rec.Code != http.StatusOK {
				t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
			}
			f.wantArtifacts(t, id, "{}", "false", "true")
			job := f.job(t, "id = ?", id)
			if job.Status != models.AnsibleJobStatusSuccessful || job.ErrorMessage != "" || len(job.Artifacts) != 0 {
				t.Errorf("the job is %s (%q) with %v, want successful with no artifacts", job.Status, job.ErrorMessage, job.Artifacts)
			}
			want := "The data this play published with set_stats was not kept (" + tc.size + ", limit 64 KiB) and is not passed to later workflow nodes."
			if notices := f.droppedNotices(t, id); !slices.Equal(notices, []string{want}) {
				t.Errorf("the job says %q, want once %q", notices, want)
			}
		})
	}
}

// workflowRoutes adds the routes a workflow run is read on.
func (f *jobVariablesRun) workflowRoutes() {
	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := ansiblehandlers.NewWorkflowHandler(repository.NewAnsibleWorkflowRepository(f.db), orgs, projects,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects), f.engine)
	f.api.GET("/ansible/workflows/:id/jobs", h.ListWorkflowJobs)
	f.api.GET("/ansible/workflow-jobs/:id", h.GetWorkflowJob)
}

func TestJobArtifacts_Secret(t *testing.T) {
	// The receiver listens on loopback, which the notification client refuses by default.
	t.Setenv("STACKWEAVER_ANSIBLE_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	f := setupJobVariablesRun(t)
	f.workflowRoutes()
	const marker = "s3cr3t-marker"
	workflow := f.workflow(t, "{}")
	run, err := f.engine.LaunchWorkflow(t.Context(), workflow, &f.ada, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := f.job(t, "workflow_job_id = ?", run.ID).ID
	f.startClaimed(t, id, "a1", "secret")
	if rec := f.complete(t, id, "secret", map[string]any{"artifacts": json.RawMessage(`{"_ansible_no_log":"` + marker + `","token":"` + marker + `"}`)}); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	f.wantArtifacts(t, id, "{}", "true", "false")

	var row string
	if err := f.db.Raw(`SELECT to_jsonb(j)::text FROM ansible_jobs j WHERE id = ?`, id).Scan(&row).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(row, "token") || strings.Contains(row, marker) {
		t.Errorf("the job's row does not hold the token sealed: %s", row)
	}
	keys, err := crypto.NewCryptoService(secretVarsTestKey)
	if err != nil {
		t.Fatal(err)
	}
	job := f.job(t, "id = ?", id)
	opened, err := ansible.OpenSecretVars(job.SecretArtifacts, keys.Decrypt)
	if err != nil || !maps.Equal(opened, map[string]any{"token": marker}) {
		t.Errorf("the sealed artifacts are %v (%v), want the token", opened, err)
	}
	if len(job.Artifacts) != 1 || string(job.Artifacts["_ansible_no_log"]) != "true" {
		t.Errorf("the plain artifacts are %v, want the marker alone", job.Artifacts)
	}

	f.engine.ProcessRunningWorkflows(t.Context())
	var org models.Organization
	if err := f.db.Take(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, path := range []string{
		"/ansible/jobs/" + id.String(),
		"/ansible/jobs/" + id.String() + "/events",
		"/ansible/jobs/" + id.String() + "/output",
		"/organizations/" + org.Name + "/ansible/jobs",
		"/organizations/" + org.Name + "/ansible/jobs/queue",
		"/projects/" + f.projectA.String() + "/ansible/jobs",
		"/ansible/workflows/" + workflow.String() + "/jobs",
		"/ansible/workflow-jobs/" + run.ID.String(),
	} {
		rec := authzRequest(t, f.api, http.MethodGet, path, f.ada, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d (%s)", path, rec.Code, rec.Body)
		}
		texts[path] = rec.Body.String()
	}
	texts["the notification"] = f.notificationOf(t, id)
	for what, query := range map[string]string{
		"the job's events":       `SELECT COALESCE(string_agg(to_jsonb(e)::text, ' '), '') FROM ansible_job_events e WHERE job_id = @job`,
		"the audit records":      `SELECT COALESCE(string_agg(to_jsonb(a)::text, ' '), '') FROM audit_logs a WHERE organization_id = @org`,
		"the workflow run's row": `SELECT COALESCE(string_agg(to_jsonb(n)::text, ' '), '') FROM ansible_workflow_node_jobs n WHERE workflow_job_id = @run`,
	} {
		var text string
		if err := f.db.Raw(query, map[string]any{"job": id, "org": f.orgA, "run": run.ID}).Scan(&text).Error; err != nil {
			t.Fatal(err)
		}
		texts[what] = text
	}
	// Neither the launch nor the completion of a job is audited, so no record can hold the value. When one
	// is added, assert here that it is written and does not.
	if records := texts["the audit records"]; records != "" {
		t.Errorf("the organization has audit records this test does not know: %s", records)
	}
	for where, text := range texts {
		if strings.Contains(text, marker) {
			t.Errorf("%s holds the secret: %s", where, text)
		}
	}

	// A play that says its data may be logged after all publishes plain data, and the marker is none of it.
	f.wantArtifacts(t, f.publish(t, `{"_ansible_no_log":false,"n":1}`), `{"n":1}`, "false", "false")
	f.wantArtifacts(t, f.publish(t, `{"_ansible_no_log":false}`), "{}", "false", "false")
}
