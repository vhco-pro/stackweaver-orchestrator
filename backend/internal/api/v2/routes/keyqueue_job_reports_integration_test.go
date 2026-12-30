// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// reportFixture is a launcher with two running Ansible jobs and a run it applies.
type reportFixture struct {
	*keyQueueFixture
	runner                         *models.Runner
	job, other                     *models.AnsibleJob
	run                            *models.Run
	launcher                       string // the launcher's token
	jobToken, otherToken, runToken string
}

func newReportFixture(t *testing.T, queues v2routes.KeyQueues) *reportFixture {
	t.Helper()
	f := &reportFixture{keyQueueFixture: newKeyQueueFixture(t, queues, nil)}
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "reports-" + sfx, Email: "reports-" + sfx + "@test.local"}
	project := &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reports-" + sfx}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reports-" + sfx}
	workspace := &models.Workspace{ID: "ws-" + sfx + "00000000", ProjectID: project.ID, Name: "reports", AgentPoolID: &pool.ID}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &project.ID, Name: "reports-" + sfx, Type: models.InventoryTypeStatic}
	f.runner = &models.Runner{
		ID: uuid.New(), OrganizationID: &f.org.ID, AgentPoolID: &pool.ID, Name: "reports-" + sfx,
		Status: models.RunnerStatusOnline, Capabilities: models.RunnerLabels(runnercontract.APICapabilities),
	}
	job := func() *models.AnsibleJob {
		return &models.AnsibleJob{
			ID: uuid.New(), ProjectID: project.ID, InventoryID: inventory.ID, JobType: models.AnsibleJobTypeAdHoc, Module: "ping",
			Status: models.AnsibleJobStatusRunning, AgentPoolID: &pool.ID, RunnerID: &f.runner.ID, Attempt: 1,
		}
	}
	f.job, f.other = job(), job()
	claimed := time.Now()
	f.run = &models.Run{
		ID: "run-" + sfx + "00000000", WorkspaceID: workspace.ID, AgentPoolID: &pool.ID, RunnerID: &f.runner.ID, Attempt: 1,
		Status: models.RunStatusApplying, ClaimedPhase: "apply", DispatchedAt: &claimed,
	}
	f.create(t, user, project, pool, workspace, inventory, f.runner, f.job, f.other, f.run)

	var err error
	if _, f.launcher, err = f.keys.CreateRunnerToken(user.ID, f.runner.ID, f.org.ID, pool.ID, "reports"); err != nil {
		t.Fatal(err)
	}
	token := func(kind models.JobType, id string) string {
		_, key, err := f.keys.CreateJobToken(f.org.ID, &pool.ID, apikey.JobPrincipal{Kind: kind, JobID: id, RunnerID: f.runner.ID, Attempt: 1}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	f.jobToken, f.otherToken = token(models.JobTypeAnsibleJob, f.job.ID.String()), token(models.JobTypeAnsibleJob, f.other.ID.String())
	f.runToken = token(models.JobTypeTofuRun, f.run.ID)
	return f
}

func (f *reportFixture) output(job *models.AnsibleJob, token, stream, line string) *http.Request {
	return f.request(http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/output", token, fmt.Sprintf(`{"runner_id":%q,"output":%q,"stream":%q}`, f.runner.ID, line, stream))
}

func (f *reportFixture) event(job *models.AnsibleJob, token, task string) *http.Request {
	return f.request(http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/events", token, fmt.Sprintf(`{"event":"galaxy_install","task":%q}`, task))
}

// holdCounter takes the lock under which a job's events get their counters.
func (f *reportFixture) holdCounter(t *testing.T, job *models.AnsibleJob) (release func()) {
	t.Helper()
	return f.hold(t, "?", int64(binary.BigEndian.Uint64(job.ID[:8])>>1)) //nolint:gosec // the shift clears the sign bit
}

// placement is a launcher's report of where the job runs, without output.
func (f *reportFixture) placement(job *models.AnsibleJob, token, digest string) *http.Request {
	return f.request(http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/output", token, fmt.Sprintf(`{"runner_id":%q,"placement":{"image_digest":%q}}`, f.runner.ID, digest))
}

// reports returns 40 reports for the job, by marker: 20 on the output route, of which every fourth is a
// placement, and 20 on the events route. An output line is its marker, and so is the digest of a placement.
func (f *reportFixture) reports() map[string]*http.Request {
	requests := map[string]*http.Request{}
	for i := range 20 {
		line, task := fmt.Sprintf("output-%02d", i), fmt.Sprintf("event-%02d", i)
		requests[line] = f.output(f.job, f.jobToken, "stdout", line)
		if i%4 == 0 {
			delete(requests, line)
			digest := fmt.Sprintf("placement-%02d", i)
			requests[digest] = f.placement(f.job, f.jobToken, digest)
		}
		requests[task] = f.event(f.job, f.jobToken, task)
	}
	return requests
}

// TestKeyQueue_JobReports proves AC-01: while a job's event counter is held, its reports hold one
// connection of the API, everything else is served, and each accepted report is stored once.
func TestKeyQueue_JobReports(t *testing.T) {
	t.Run("the reports of a job wait in memory", func(t *testing.T) {
		queues := v2routes.NewKeyQueues()
		f := newReportFixture(t, queues)
		release := f.holdCounter(t, f.job)
		// A placement without output can finish while the counter is held. Put an event at the
		// head of the queue so every other report has to wait for it.
		reports := f.reports()
		first := f.serveAll(t, map[string]*http.Request{"event-00": reports["event-00"]})
		eventually(t, "the first event waits for the counter", func() bool { return f.advisoryWaits(t) == 1 })
		delete(reports, "event-00")
		wait := f.serveAll(t, reports)
		eventually(t, "39 reports wait in the queue", func() bool { return queues.JobReports.WaitingFor(f.job.ID.String()) == 39 })
		f.oneConnection(t)

		for name, req := range map[string]*http.Request{
			"a report of another job": f.output(f.other, f.otherToken, "stdout", "other"),
			"a heartbeat":             f.request(http.MethodPost, "/api/v2/runner/heartbeat", f.launcher, `{"runner_id":"`+f.runner.ID.String()+`","status":"busy"}`),
			"a state upload":          f.request(http.MethodPost, "/api/v2/runner/jobs/"+f.run.ID+"/state", f.runToken, `{"state":"`+base64.StdEncoding.EncodeToString([]byte(`{"version":4,"serial":1,"lineage":"keyqueue","resources":[],"outputs":{}}`))+`"}`),
			// No request asked for readiness before, so this one pings the pool.
			"the readiness probe": f.request(http.MethodGet, "/readyz", "", ""),
		} {
			if w := f.serve(req); w.Code != http.StatusOK {
				t.Errorf("%s answered %d while the reports waited, want 200: %s", name, w.Code, w.Body)
			}
		}
		if n := queues.JobReports.WaitingFor(f.job.ID.String()); n != 39 {
			t.Fatalf("%d reports wait after the other requests, want 39", n)
		}

		release()
		var accepted, placements []string
		var outputBytes int64
		for _, a := range append(first(), wait()...) {
			switch a.Code {
			case http.StatusOK:
				if strings.HasPrefix(a.marker, "placement") {
					placements = append(placements, a.marker)
					continue
				}
				accepted = append(accepted, a.marker)
				if a.marker[:6] == "output" {
					outputBytes += int64(len(a.marker))
				}
			case http.StatusTooManyRequests:
			default:
				t.Errorf("report %s answered %d: %s", a.marker, a.Code, a.Body)
			}
		}
		if len(accepted) == 0 {
			t.Fatal("no report was accepted")
		}
		f.stored(t, accepted, outputBytes)
		var job models.AnsibleJob
		if err := f.db.Take(&job, "id = ?", f.job.ID).Error; err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(placements, job.Placement.ImageDigest) {
			t.Errorf("the job's image digest is %q, want that of an accepted placement: %v", job.Placement.ImageDigest, placements)
		}
	})

	t.Run("without the queue they take the pool", func(t *testing.T) {
		f := newReportFixture(t, v2routes.KeyQueues{})
		release := f.holdCounter(t, f.job)
		wait := f.serveAll(t, f.reports())
		f.fillsThePool(t)
		release()
		wait()
	})
}

// stored asserts that the job's events are exactly markers, once each and numbered from 1, and that
// its output accounting is outputBytes.
func (f *reportFixture) stored(t *testing.T, markers []string, outputBytes int64) {
	t.Helper()
	var events []models.AnsibleJobEvent
	if err := f.db.Where("job_id = ?", f.job.ID).Order("counter").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	stored := make([]string, len(events))
	for i, e := range events {
		if e.Counter != i+1 {
			t.Errorf("event %d has the counter %d", i+1, e.Counter)
		}
		stored[i] = e.Task + e.Stdout
	}
	slices.Sort(stored)
	slices.Sort(markers)
	if !slices.Equal(stored, markers) {
		t.Errorf("the job's events are %v, want the accepted reports %v", stored, markers)
	}
	var job models.AnsibleJob
	if err := f.db.Take(&job, "id = ?", f.job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.OutputBytes != outputBytes {
		t.Errorf("the job accounts %d bytes of output, want %d", job.OutputBytes, outputBytes)
	}
}
