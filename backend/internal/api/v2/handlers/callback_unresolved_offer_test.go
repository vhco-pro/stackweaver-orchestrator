// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A provisioning callback's job without a limit has no host yet, and an empty limit would run the
// play on the whole inventory: no launcher may get it (#1647).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// AC-05.
func TestCallback_UnresolvedJobIsNeverOffered(t *testing.T) {
	t.Run("offered and claimed", func(t *testing.T) {
		f := setupClaimRouteFixture(t)
		id, _ := f.seedStart(t, startRouteCases[0])
		set := func(columns map[string]any) {
			t.Helper()
			if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).Updates(columns).Error; err != nil {
				t.Fatal(err)
			}
		}
		offered := func() int {
			t.Helper()
			rec := f.do(t, f.token, http.MethodPost, "/heartbeat", runnercontract.HeartbeatRequest{RunnerID: f.runnerA1.ID.String(), Status: "online", AvailableCapacity: 1})
			var resp runnercontract.HeartbeatResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("heartbeat = HTTP %d (%v): %s", rec.Code, err, rec.Body)
			}
			return len(resp.PendingJobs)
		}
		start := func() int {
			t.Helper()
			return f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(startRouteCases[0])).Code
		}

		queuedAt := f.ansibleJob(t, uuid.MustParse(id)).QueuedAt
		set(map[string]any{"callback_address": "192.0.2.7", "limit": "", "queued_at": nil})
		if n := offered(); n != 0 {
			t.Errorf("an idle launcher was offered %d jobs, want none", n)
		}
		if code := start(); code != http.StatusConflict {
			t.Errorf("claiming the job = HTTP %d, want 409", code)
		}
		if job := f.ansibleJob(t, uuid.MustParse(id)); job.Status != models.AnsibleJobStatusPending || job.RunnerID != nil {
			t.Errorf("the job is %s with runner %v, want it pending without one", job.Status, job.RunnerID)
		}

		// The same launcher gets the job once its host is known.
		set(map[string]any{"limit": "web1", "queued_at": queuedAt})
		if n := offered(); n != 1 {
			t.Errorf("the launcher was offered %d jobs, want the resolved one", n)
		}
		if code := start(); code != http.StatusOK {
			t.Errorf("claiming the resolved job = HTTP %d, want 200", code)
		}
	})

	t.Run("served", func(t *testing.T) {
		f := setupAgentPrepFixture(t)
		r, svc := f.jobTokenRouter()
		job := f.seedJob(t, nil, f.runnerA1)
		if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
			t.Fatalf("mint: %d", code)
		}
		if err := f.db.Model(job).Updates(map[string]any{"callback_address": "192.0.2.7", "limit": ""}).Error; err != nil {
			t.Fatal(err)
		}
		const sentence = "The host that called is no longer the host this job was started for. Nothing was run."
		rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), sentence) {
			t.Errorf("artifacts = HTTP %d: %s; want 409 with %q", rec.Code, rec.Body, sentence)
		}
		var stored models.AnsibleJob
		if err := f.db.First(&stored, "id = ?", job.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.Status != models.AnsibleJobStatusFailed || stored.ErrorMessage != sentence {
			t.Errorf("the job is %s: %q, want it failed with %q", stored.Status, stored.ErrorMessage, sentence)
		}
	})
}
