// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
)

// recapOf is the output callback's recap of a play over hosts that each changed two tasks.
func recapOf(hosts int) string {
	stats := make([]string, hosts)
	for i := range stats {
		stats[i] = fmt.Sprintf(`"web-%d":{"ok":5,"changed":2,"failures":0,"skipped":1,"unreachable":0,"rescued":0,"ignored":0}`, i)
	}
	return `{"_event":"v2_playbook_on_stats","_timestamp":"2026-12-27T10:00:00Z","stats":{` + strings.Join(stats, ",") + `}}`
}

// TestKeyQueue_RefusedRecap proves that a job keeps its recap, its totals and its artifacts when the report
// that carried the recap was refused, and that a recap which was stored is not stored again.
func TestKeyQueue_RefusedRecap(t *testing.T) {
	queues := v2routes.KeyQueues{JobReports: keyqueue.New("job report", keyqueue.Options{MaxWaiters: 1, Timeout: 400 * time.Millisecond})}
	f := newReportFixture(t, queues)
	for name, c := range map[string]struct {
		job     *models.AnsibleJob
		token   string
		refused bool
	}{
		"refused": {f.job, f.jobToken, true},
		"stored":  {f.other, f.otherToken, false},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			f.create(t, &models.RunnerJobExecution{ID: uuid.New(), RunnerID: f.runner.ID, JobType: models.JobTypeAnsibleJob, JobID: c.job.ID, Status: models.JobExecutionStatusRunning, StartedAt: &now})
			want := http.StatusOK
			release := func() {}
			if c.refused {
				want, release = http.StatusTooManyRequests, holdKey(t, queues.JobReports, c.job.ID.String())
			}
			if w := f.serve(f.output(c.job, c.token, "stdout", recapOf(3))); w.Code != want {
				t.Fatalf("the recap's report answered %d, want %d: %s", w.Code, want, w.Body)
			}
			release()
			body, err := json.Marshal(map[string]any{
				"runner_id": f.runner.ID, "attempt": 1, "status": "completed", "recap": recapOf(3), "artifacts": map[string]any{"release": "v2"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if w := f.serve(f.request(http.MethodPost, "/api/v2/runner/jobs/"+c.job.ID.String()+"/complete", c.token, string(body))); w.Code != http.StatusOK {
				t.Fatalf("the completion answered %d: %s", w.Code, w.Body)
			}
			var job models.AnsibleJob
			if err := f.db.Take(&job, "id = ?", c.job.ID).Error; err != nil {
				t.Fatal(err)
			}
			if job.Status != models.AnsibleJobStatusSuccessful || job.HostsTotal != 3 || job.HostsOk != 15 || job.HostsChanged != 6 || job.HostsSkipped != 3 || job.HostsFailed != 0 {
				t.Errorf("the job is %s with %d hosts, %d ok, %d changed, %d skipped and %d failed, want successful with 3, 15, 6, 3 and 0",
					job.Status, job.HostsTotal, job.HostsOk, job.HostsChanged, job.HostsSkipped, job.HostsFailed)
			}
			if !strings.Contains(fmt.Sprint(job.Artifacts), "v2") {
				t.Errorf("the job's artifacts are %v, want what the play published", job.Artifacts)
			}
			var recaps []models.AnsibleJobEvent
			if err := f.db.Find(&recaps, "job_id = ? AND event = ?", c.job.ID, "v2_playbook_on_stats").Error; err != nil {
				t.Fatal(err)
			}
			if len(recaps) != 1 || !strings.Contains(recaps[0].Stdout, "web-2") {
				t.Errorf("the job has the recaps %+v, want one", recaps)
			}
		})
	}
}
