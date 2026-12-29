// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A launcher that restarts counts the full timeout again from its new job token, so each token issued
// for an active claim moves the attempt's state deadline to one hour past that timeout: later, never
// earlier. An attempt that was canceled gets no token and keeps its deadline.
func TestJobToken_MovesTheApplyAttemptsDeadlineLaterOnly(t *testing.T) {
	f := setupClaimRouteFixture(t)
	var cfg startRouteCase
	for _, c := range startRouteCases {
		if c.name == "apply" {
			cfg = c
		}
	}
	id, _ := f.seedStart(t, cfg)
	if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
		t.Fatalf("start = HTTP %d %s", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	setTimeout := func(seconds int) {
		t.Helper()
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_timeout", seconds).Error; err != nil {
			t.Fatal(err)
		}
	}
	token := func() int {
		t.Helper()
		return f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: 1, Phase: cfg.phase, RunType: cfg.runType}).Code
	}
	deadline := func() time.Time {
		t.Helper()
		var attempt models.ApplyAttempt
		if err := f.db.Take(&attempt, "run_id = ? AND attempt = ?", id, run.Attempt).Error; err != nil {
			t.Fatal(err)
		}
		return attempt.StateDeadline
	}
	// Put the claim's deadline in the past of what any token will ask for, so every move is visible.
	claimed := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Microsecond)
	if err := f.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", id).Update("state_deadline", claimed).Error; err != nil {
		t.Fatal(err)
	}

	// A timeout of 10 minutes asks for 70 minutes from now, which is earlier: nothing moves.
	setTimeout(600)
	if code := token(); code != http.StatusOK {
		t.Fatalf("token with a lowered timeout = HTTP %d", code)
	}
	if got := deadline(); !got.Equal(claimed) {
		t.Errorf("deadline after a token with a lowered timeout = %s, want it left at %s", got, claimed)
	}

	// A timeout of 3 hours asks for 4 hours from now: the deadline moves there.
	setTimeout(3 * 3600)
	before := time.Now()
	if code := token(); code != http.StatusOK {
		t.Fatalf("second token = HTTP %d", code)
	}
	moved := deadline()
	want := before.Add(3*time.Hour + models.ApplyStateGrace)
	if moved.Before(want.Add(-time.Second)) || moved.After(time.Now().Add(3*time.Hour+models.ApplyStateGrace).Add(time.Second)) {
		t.Errorf("deadline after a token with a 3 hour timeout = %s, want about %s", moved, want)
	}

	// A canceled attempt gets no token, and a request for one moves nothing.
	setTimeout(10 * 3600)
	f.cancelAsTheAPIDoes(t, id)
	if code := token(); code == http.StatusOK {
		t.Errorf("a canceled attempt got a job token")
	}
	if got := deadline(); !got.Equal(moved) {
		t.Errorf("deadline after a token request for a canceled attempt = %s, want it left at %s", got, moved)
	}
}

// An attempt whose run ended, or was re-queued and claimed again, gets no token for itself, and a
// request for one leaves its deadline alone.
func TestJobToken_AnEndedOrRequeuedAttemptKeepsItsDeadline(t *testing.T) {
	f := setupClaimRouteFixture(t)
	var cfg startRouteCase
	for _, c := range startRouteCases {
		if c.name == "apply" {
			cfg = c
		}
	}
	for name, change := range map[string]map[string]any{
		"ended":                       {"status": models.RunStatusErrored, "dispatched_at": nil, "completed_at": time.Now()},
		"re-queued and claimed again": {"attempt": 2, "phase_attempt": 2},
	} {
		t.Run(name, func(t *testing.T) {
			id, _ := f.seedStart(t, cfg)
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", f.expected(cfg)); rec.Code != http.StatusOK {
				t.Fatalf("start = HTTP %d %s", rec.Code, rec.Body.String())
			}
			var first models.ApplyAttempt
			if err := f.db.Take(&first, "run_id = ? AND attempt = 1", id).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&models.Workspace{}).Where("id = (SELECT workspace_id FROM runs WHERE id = ?)", id).Update("run_timeout", 10*3600).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Model(&models.Run{}).Where("id = ?", id).Updates(change).Error; err != nil {
				t.Fatal(err)
			}
			rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/token", runnercontract.JobTokenRequest{Attempt: 1, Phase: cfg.phase, RunType: cfg.runType})
			if rec.Code == http.StatusOK {
				t.Errorf("the first attempt got a job token after its run %s", name)
			}
			var after models.ApplyAttempt
			if err := f.db.Take(&after, "id = ?", first.ID).Error; err != nil || !after.StateDeadline.Equal(first.StateDeadline) {
				t.Errorf("deadline = %s (%v), want it left at %s", after.StateDeadline, err, first.StateDeadline)
			}
		})
	}
}
