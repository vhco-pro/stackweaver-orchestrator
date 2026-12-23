// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type unplacedRow struct {
	Status   string
	RunnerID *string
	Attempt  int
}

func (f *claimRouteFixture) unplacedRow(t *testing.T, table, id string) unplacedRow {
	t.Helper()
	var row unplacedRow
	if err := f.db.Table(table).Select("status", "runner_id", "attempt").Where("id::text = ?", id).Take(&row).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

// A job its launcher could not place goes back to the pool, where it can be claimed again as the
// next attempt, until its attempts are used up. An apply ends, as it always did.
func TestUnplacedJobReturnsToItsPool(t *testing.T) {
	for _, cfg := range startRouteCases {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, table, token := f.startCompletion(t, cfg)
			report := runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: cfg.phase, Status: "failed", ExitCode: 1,
				ErrorMessage: "the job could not be placed: exceeded quota", Unplaced: true,
			}
			// An apply is refused with the launcher's key; the launcher then reports it failed.
			rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/complete", report)
			row := f.unplacedRow(t, table, id)
			if cfg.phase == "apply" {
				if rec.Code != http.StatusConflict || row.Status != string(models.RunStatusApplying) {
					t.Fatalf("an unplaced apply = HTTP %d and %s, want 409 and no change", rec.Code, row.Status)
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("complete = HTTP %d: %s", rec.Code, rec.Body)
			}
			if row.Status != "pending" || row.RunnerID != nil || row.Attempt != 1 {
				t.Fatalf("after the report: %+v, want pending without a runner", row)
			}
			var locks int64
			if err := f.db.Model(&models.StateLock{}).Where("locked_by = ?", id).Count(&locks).Error; err != nil || locks != 0 {
				t.Fatalf("state locks held = %d (%v), want none", locks, err)
			}

			// The old attempt's token is spent, and the next attempt is claimed as any other.
			if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code == http.StatusOK {
				t.Fatal("the settled attempt reported a second time")
			}
			// The last attempt fails the job. Its number is set rather than reached.
			if err := f.db.Table(table).Where("id::text = ?", id).Update("attempt", maxUnplacedAttempts-1).Error; err != nil {
				t.Fatal(err)
			}
			start := f.expected(cfg)
			start.Attempt = maxUnplacedAttempts
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", start); rec.Code != http.StatusOK {
				t.Fatalf("starting the next attempt = HTTP %d: %s", rec.Code, rec.Body)
			}
			rec = f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: maxUnplacedAttempts, Phase: cfg.phase, RunType: cfg.runType})
			var last runnercontract.JobToken
			if err := json.Unmarshal(rec.Body.Bytes(), &last); err != nil || last.Token == "" {
				t.Fatalf("token of the last attempt = HTTP %d (%v)", rec.Code, err)
			}
			report.Attempt = maxUnplacedAttempts
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusConflict {
				t.Fatalf("a last attempt reported unplaced = HTTP %d, want 409", rec.Code)
			}
			if rec := f.do(t, last.Token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusOK {
				t.Fatalf("completing the last attempt = HTTP %d: %s", rec.Code, rec.Body)
			}
			if row := f.unplacedRow(t, table, id); row.Status == "pending" || row.Status == "running" || row.Status == "planning" {
				t.Fatalf("after the last attempt the job is %s, want it ended", row.Status)
			}
		})
	}
}

// An executor cannot give itself another attempt: with the job's token the report is a failure.
func TestUnplacedReportOfAnExecutorFailsTheJob(t *testing.T) {
	for _, cfg := range startRouteCases[:3] {
		t.Run(cfg.name, func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			id, table, token := f.startCompletion(t, cfg)
			if rec := f.do(t, token.Token, http.MethodPost, "/jobs/"+id+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: cfg.phase, Status: "failed", ErrorMessage: "x", Unplaced: true,
			}); rec.Code != http.StatusOK {
				t.Fatalf("complete = HTTP %d: %s", rec.Code, rec.Body)
			}
			if row := f.unplacedRow(t, table, id); row.Status != "failed" && row.Status != "errored" {
				t.Errorf("the job is %s, want it failed", row.Status)
			}
		})
	}
}

// A launcher is offered what it asks for: nothing while it holds back, also when it runs nothing,
// and one job while it tries whether it can place again. The rest stays free for another launcher.
func TestHeartbeatOffersWhatTheLauncherAsksFor(t *testing.T) {
	f := setupClaimRouteFixture(t)
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("max_concurrent_jobs", 3).Error; err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 3)
	for i := range ids {
		ids[i], _ = f.seedStart(t, startRouteCases[0])
	}
	reserved := func() int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.AnsibleJob{}).Where("id IN ? AND runner_id IS NOT NULL", ids).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The second reports a job the API has already settled, which must not widen what it asks for.
	for i, capacity := range []int{0, 1, 3} {
		rec := f.do(t, f.token, http.MethodPost, "/heartbeat", runnercontract.HeartbeatRequest{RunnerID: f.runnerA1.ID.String(), Status: "online", CurrentJobs: i % 2, AvailableCapacity: capacity})
		var resp runnercontract.HeartbeatResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("heartbeat = HTTP %d (%v)", rec.Code, err)
		}
		if got := reserved(); len(resp.PendingJobs) != capacity || got != int64(capacity) {
			t.Errorf("asking for %d: %d offered, %d reserved", capacity, len(resp.PendingJobs), got)
		}
	}
}

// Only a claim that has started can be unplaced, and an Ansible job with events has run.
func TestUnplacedReportNeedsAnUnusedClaim(t *testing.T) {
	cfg := startRouteCases[0]
	f := setupClaimRouteFixture(t)
	report := runnercontract.JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Attempt: 1, Status: "failed", ErrorMessage: "x", Unplaced: true}
	waiting, table := f.seedStart(t, cfg)
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+waiting+"/complete", report); rec.Code != http.StatusConflict {
		t.Errorf("a report for a waiting job = HTTP %d, want 409", rec.Code)
	}
	if row := f.unplacedRow(t, table, waiting); row.Status != "pending" || row.Attempt != 0 {
		t.Errorf("the waiting job is %+v, want it untouched", row)
	}
	id, _, _ := f.startCompletion(t, cfg)
	t.Cleanup(func() { f.db.Where("job_id = ?", id).Delete(&models.AnsibleJobEvent{}) })
	if err := f.db.Create(&models.AnsibleJobEvent{JobID: uuid.MustParse(id), Event: "runner_output", Counter: 1, Stdout: "PLAY [all]"}).Error; err != nil {
		t.Fatal(err)
	}
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/complete", report); rec.Code != http.StatusConflict {
		t.Errorf("a report for a job with events = HTTP %d, want 409", rec.Code)
	}
	if row := f.unplacedRow(t, table, id); row.Status != "running" {
		t.Errorf("the job with events is %s, want it running until its failure is reported", row.Status)
	}
}

// An event or a line of output that passed its authorization while the job was going back to its pool
// is refused once it has: it is of an attempt that is over, and the next one must not carry it.
func TestAnEventCannotCrossARequeue(t *testing.T) {
	for path, body := range map[string]any{
		"/events": runnercontract.JobEventRequest{Event: "galaxy_install"},
		"/output": runnercontract.JobOutputRequest{Output: "PLAY [all]", Stream: "stdout"},
	} {
		t.Run(path[1:], func(t *testing.T) {
			f := setupClaimRouteFixture(t)
			if output, ok := body.(runnercontract.JobOutputRequest); ok {
				output.RunnerID = f.runnerA1.ID.String()
				body = output
			}
			id, _, token := f.startCompletion(t, startRouteCases[0])
			t.Cleanup(func() { f.db.Where("job_id = ?", id).Delete(&models.AnsibleJobEvent{}) })
			tx := f.db.Begin()
			defer tx.Rollback()
			if err := tx.Exec("SELECT 1 FROM ansible_jobs WHERE id = ? FOR UPDATE", id).Error; err != nil {
				t.Fatal(err)
			}
			if err := tx.Exec("UPDATE ansible_jobs SET status = 'pending', runner_id = NULL, started_at = NULL WHERE id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			code := make(chan int, 1)
			go func() { code <- f.do(t, token.Token, http.MethodPost, "/jobs/"+id+path, body).Code }()
			// The request is past its authorization once it waits for the job's row.
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				var waiting int64
				if err := f.db.Raw("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database() AND (query ILIKE '%ansible_job%')").Scan(&waiting).Error; err != nil {
					t.Fatal(err)
				}
				if waiting > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the request never waited for the job")
				}
			}
			if err := tx.Commit().Error; err != nil {
				t.Fatal(err)
			}
			if got := <-code; got != http.StatusForbidden {
				t.Errorf("the late request = HTTP %d, want 403", got)
			}
			var events int64
			if err := f.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ?", id).Count(&events).Error; err != nil || events != 0 {
				t.Errorf("%d events stored (%v), want none", events, err)
			}
		})
	}
}
