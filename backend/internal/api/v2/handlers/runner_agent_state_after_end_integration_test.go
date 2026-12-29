// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// lateApply is an apply that was claimed through the start route, so it has its attempt record, and
// whose job token has expired, as it has once the run ended or was claimed again.
type lateApply struct {
	*claimRouteFixture
	runID string
	token string
}

func startLateApply(t *testing.T, f *claimRouteFixture) *lateApply {
	t.Helper()
	var cfg startRouteCase
	for _, c := range startRouteCases {
		if c.name == "apply" {
			cfg = c
		}
	}
	id, _, token := f.startCompletion(t, cfg)
	t.Cleanup(func() {
		f.db.Where("run_id = ?", id).Delete(&models.StateVersion{})
		var run models.Run
		if err := f.db.Select("workspace_id").Take(&run, "id = ?", id).Error; err == nil {
			f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateObjectDisposal{})
		}
	})
	return &lateApply{claimRouteFixture: f, runID: id, token: token.Token}
}

// end does what the end of a run does to its credentials: every job token of the run expires.
func (a *lateApply) end(t *testing.T, status models.RunStatus) {
	t.Helper()
	if err := a.keys.RevokeJobTokens(models.JobTypeTofuRun, a.runID); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"status": status, "completed_at": now, "dispatched_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := repository.NewRunRepository(a.db).ReleaseStateLock(a.workspace(t), a.runID); err != nil {
		t.Fatal(err)
	}
}

func (a *lateApply) workspace(t *testing.T) string {
	t.Helper()
	var run models.Run
	if err := a.db.Select("workspace_id").Take(&run, "id = ?", a.runID).Error; err != nil {
		t.Fatal(err)
	}
	return run.WorkspaceID
}

// upload sends a state with the apply's job token and returns the status and the error code.
func (a *lateApply) upload(t *testing.T, sequence int, final bool, writer string) (int, string) {
	t.Helper()
	body := fenceState(sequence+1, writer)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+a.runID+"/state", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(runnercontract.StateSequenceHeader, strconv.Itoa(sequence))
	digest := sha256.Sum256(body)
	req.Header.Set(runnercontract.StateDigestHeader, hex.EncodeToString(digest[:]))
	if final {
		req.Header.Set(runnercontract.StateFinalHeader, "true")
	}
	rec := httptest.NewRecorder()
	a.router.ServeHTTP(rec, req)
	return rec.Code, errorCode(t, rec.Body.Bytes())
}

func (a *lateApply) currentStateHas(t *testing.T, writer string) bool {
	t.Helper()
	latest, err := repository.NewStateVersionRepository(a.db).GetLatest(a.workspace(t))
	if err != nil {
		return false
	}
	raw, err := a.handler.stateService.ReadVersionObject(t.Context(), latest.ID)
	return err == nil && bytes.Contains(raw, []byte(`"`+writer+`"`))
}

// After a run ended, its job token is accepted only to deliver the state of the attempt it was made
// for, and only while that attempt is open (AC-08). The run keeps the status it ended with (AC-02).
func TestUploadState_AfterTheRunEnded(t *testing.T) {
	for _, status := range []models.RunStatus{models.RunStatusCancelled, models.RunStatusErrored} {
		t.Run("the state of an apply that ended "+string(status)+" becomes current", func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			a.end(t, status)
			if code, refusal := a.upload(t, 1, false, "late"); code != http.StatusOK {
				t.Fatalf("late upload: %d %q, want 200", code, refusal)
			}
			if !a.currentStateHas(t, "late") {
				t.Error("the late state is not the workspace's current state")
			}
			var run models.Run
			if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil || run.Status != status {
				t.Errorf("the run is %s (%v) after its late state, want it left %s", run.Status, err, status)
			}
		})
	}

	t.Run("after the attempt's deadline", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		a.end(t, models.RunStatusErrored)
		if err := a.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", a.runID).Update("state_deadline", time.Now().Add(-time.Minute)).Error; err != nil {
			t.Fatal(err)
		}
		if code, _ := a.upload(t, 1, false, "late"); code != http.StatusForbidden {
			t.Errorf("upload after the deadline: %d, want 403", code)
		}
		if a.currentStateHas(t, "late") {
			t.Error("a state delivered after the deadline became current")
		}
	})

	t.Run("after its final state", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		if code, refusal := a.upload(t, 1, true, "final"); code != http.StatusOK {
			t.Fatalf("the final upload: %d %q", code, refusal)
		}
		a.end(t, models.RunStatusErrored)
		if code, _ := a.upload(t, 2, false, "after-final"); code != http.StatusForbidden {
			t.Errorf("an upload after the final one: %d, want 403", code)
		}
		// The final upload itself, sent again after its answer was lost, still gets its receipt.
		if code, refusal := a.upload(t, 1, true, "final"); code != http.StatusOK {
			t.Errorf("the final upload repeated: %d %q, want 200", code, refusal)
		}
		if !a.currentStateHas(t, "final") {
			t.Error("the final state is not current")
		}
	})

	t.Run("after its launcher was deleted", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		a.end(t, models.RunStatusErrored)
		// What deleting a launcher leaves: no row, and nothing that names it.
		for _, clear := range []func() error{
			func() error {
				return a.db.Where("runner_id = ?", a.runnerA1.ID).Delete(&models.RunnerJobExecution{}).Error
			},
			func() error {
				return a.db.Model(&models.Run{}).Where("runner_id = ?", a.runnerA1.ID).Update("runner_id", nil).Error
			},
			func() error { return a.db.Delete(&models.Runner{}, "id = ?", a.runnerA1.ID).Error },
		} {
			if err := clear(); err != nil {
				t.Fatal(err)
			}
		}
		if code, _ := a.upload(t, 1, false, "late"); code == http.StatusOK {
			t.Error("an upload was accepted after its launcher was deleted")
		}
	})

	t.Run("on the other routes", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		a.end(t, models.RunStatusErrored)
		for _, path := range []string{"/output", "/complete"} {
			rec := a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+path, map[string]any{"runner_id": a.runnerA1.ID.String(), "status": "completed", "output": "x"})
			if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTokenRevoked {
				t.Errorf("POST %s with the expired token: %d %s, want 403 %s", path, rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobTokenRevoked)
			}
		}
		if rec := a.do(t, a.token, http.MethodGet, "/jobs/"+a.runID+"/status", nil); rec.Code != http.StatusForbidden {
			t.Errorf("GET /status with the expired token: %d, want 403", rec.Code)
		}
	})

	t.Run("for another run", func(t *testing.T) {
		f := setupClaimRouteFixture(t)
		a, other := startLateApply(t, f), startLateApply(t, f)
		a.end(t, models.RunStatusErrored)
		body, _ := json.Marshal(map[string]any{"runner_id": f.runnerA1.ID.String()})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+other.runID+"/state", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+a.token)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("the expired token on another run's state route: %d, want 403", rec.Code)
		}
	})

	t.Run("the first attempt of a run that was claimed again", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		if err := a.keys.RevokeJobTokens(models.JobTypeTofuRun, a.runID); err != nil {
			t.Fatal(err)
		}
		// The second attempt, by another launcher, is running.
		if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"attempt": 2, "phase_attempt": 2, "runner_id": a.runnerA2.ID}).Error; err != nil {
			t.Fatal(err)
		}
		code, refusal := a.upload(t, 1, false, "first-attempt")
		if code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
			t.Errorf("the first attempt's upload while the second runs: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
		}
		// The second attempt ended without writing a state: the first one's is still only refused.
		if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"status": models.RunStatusErrored, "dispatched_at": nil}).Error; err != nil {
			t.Fatal(err)
		}
		code, refusal = a.upload(t, 1, false, "first-attempt")
		if code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
			t.Errorf("the first attempt's upload after the second ended: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
		}
		if a.currentStateHas(t, "first-attempt") {
			t.Error("the first attempt's state became current")
		}
	})
}

// The launcher of an apply that has its job token could not place it, or its pod never got a node. Nothing of
// the apply ran, so its attempt closes, and the workspace can be deleted without force. An executor that says
// the same is not believed, and neither is a launcher whose attempt has already stored a state.
func TestJobComplete_AnApplyThatNeverStartedLeavesNoUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name       string
		byLauncher bool
		canceled   bool
		ownKey     bool // the launcher's key alone, without the job token
		uploaded   bool
		wantReason string
	}{
		{name: "reported with the job token", byLauncher: true, wantReason: models.ApplyAttemptClosedUnstarted},
		{name: "canceled meanwhile", byLauncher: true, canceled: true, wantReason: models.ApplyAttemptClosedUnstarted},
		{name: "canceled meanwhile, reported with the launcher's key", byLauncher: true, canceled: true, ownKey: true, wantReason: models.ApplyAttemptClosedUnstarted},
		{name: "a state was stored", byLauncher: true, uploaded: true},
		{name: "the executor says so", wantReason: models.ApplyAttemptClosedByCompletion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			if tc.uploaded {
				if code, refusal := a.upload(t, 1, false, "checkpoint"); code != http.StatusOK {
					t.Fatalf("the upload: %d %q", code, refusal)
				}
			}
			if tc.canceled {
				if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"status": models.RunStatusCancelled, "completed_at": time.Now()}).Error; err != nil {
					t.Fatal(err)
				}
			}
			token, headers, want := a.token, map[string]string{}, http.StatusOK
			if tc.byLauncher {
				headers[runnercontract.LauncherKeyHeader] = a.claimRouteFixture.token
			}
			if tc.ownKey {
				token, want = a.claimRouteFixture.token, http.StatusConflict // the answer for a run that is over
			}
			rec := a.do(t, token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: a.runnerA1.ID.String(), Status: "failed", ErrorMessage: "the job could not be placed", Attempt: 1, Phase: "apply",
				ReportedByLauncher: true, Stopped: true, NeverStarted: true,
			}, headers)
			if rec.Code != want {
				t.Fatalf("complete: %d %s, want %d", rec.Code, rec.Body, want)
			}
			if attempt := a.attemptOf(t); (attempt.ClosedAt != nil) != (tc.wantReason != "") || attempt.CloseReason != tc.wantReason {
				t.Errorf("attempt closed at %v for %q, want reason %q", attempt.ClosedAt, attempt.CloseReason, tc.wantReason)
			}
			if tc.wantReason == models.ApplyAttemptClosedUnstarted {
				wantApplyNeverStarted(t, a.db, a.runID, 1)
			}
		})
	}
}

// The executor's own report of how the apply ended closes its attempt. A launcher's report in its
// place, such as a timeout, does not: the stopped executor may still hold the state the apply left.
// The launcher proves itself with its own key beside the job token. The executor holds the job token
// only, so saying that it is the launcher gets it nothing. The launcher's report confirms the stop only
// when it says that it knows of it.
func TestJobComplete_OnlyTheExecutorsReportClosesTheAttempt(t *testing.T) {
	for _, tc := range []struct {
		name        string
		byLauncher  bool
		launcherKey bool
		timedOut    bool
		stateLost   bool
		stopped     bool
		wantReason  string
		wantUpload  int
		wantStopped bool
	}{
		{"the executor reports", false, false, false, false, false, models.ApplyAttemptClosedByCompletion, http.StatusForbidden, false},
		{"the executor reports that it lost the state", false, false, false, true, false, models.ApplyAttemptClosedWithoutState, http.StatusForbidden, false},
		{"the executor says it is the launcher", true, false, false, false, true, models.ApplyAttemptClosedByCompletion, http.StatusForbidden, false},
		{"the launcher reports a stop", true, true, false, false, true, "", http.StatusOK, true},
		{"the launcher reports a start without an answer", true, true, false, false, false, "", http.StatusOK, false},
		{"the launcher reports the timeout", true, true, true, false, false, "", http.StatusOK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			headers := map[string]string{}
			if tc.launcherKey {
				headers[runnercontract.LauncherKeyHeader] = a.claimRouteFixture.token
			}
			rec := a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
				RunnerID: a.runnerA1.ID.String(), Status: "failed", ErrorMessage: "the apply timed out", Attempt: 1, Phase: "apply",
				ReportedByLauncher: tc.byLauncher, TimedOut: tc.timedOut, StateLost: tc.stateLost, Stopped: tc.stopped,
			}, headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
			}
			var attempt models.ApplyAttempt
			if err := a.db.Take(&attempt, "run_id = ?", a.runID).Error; err != nil {
				t.Fatal(err)
			}
			if (attempt.ClosedAt != nil) != (tc.wantReason != "") || attempt.CloseReason != tc.wantReason {
				t.Errorf("attempt closed at %v for %q, want reason %q", attempt.ClosedAt, attempt.CloseReason, tc.wantReason)
			}
			if (attempt.StoppedAt != nil) != tc.wantStopped {
				t.Errorf("the stop was confirmed at %v, want it confirmed: %t", attempt.StoppedAt, tc.wantStopped)
			}
			if code, refusal := a.upload(t, 1, false, "late"); code != tc.wantUpload {
				t.Errorf("a state delivered after the report: %d %q, want %d", code, refusal, tc.wantUpload)
			}
			if got := a.currentStateHas(t, "late"); got != (tc.wantUpload == http.StatusOK) {
				t.Errorf("the late state is current: %t, want %t", got, tc.wantUpload == http.StatusOK)
			}
		})
	}
}

// Somebody can delete the version an upload stored before the executor saw the answer. The upload sent
// again is then refused as superseded, so its executor has the state kept, and the missing version is
// no proof that the apply stored its state.
func TestUploadState_ItsVersionWasDeletedBeforeTheAnswerArrived(t *testing.T) {
	for _, final := range []bool{false, true} {
		t.Run(fmt.Sprintf("final %t", final), func(t *testing.T) { testDeletedVersion(t, final) })
	}
}

// Once a final keep closed the attempt, a checkpoint that was stored before it gets no second chance: the
// executor said itself that the kept state is the last one.
func TestKeptState_AFinalKeepEndsWhatAnEarlierUploadMayKeep(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	if code, refusal := a.upload(t, 1, false, "checkpoint"); code != http.StatusOK {
		t.Fatalf("the checkpoint: %d %q", code, refusal)
	}
	keep := func(body []byte, final string) int {
		digest := sha256.Sum256(body)
		return a.keepFrom(t, bytes.NewReader(body), digest[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateFinalHeader, final).Code
	}
	if code := keep([]byte("the last state"), "true"); code != http.StatusOK {
		t.Fatalf("the final keep: %d", code)
	}
	if err := a.db.Delete(&models.StateVersion{}, "id = ?", *a.attemptOf(t).LastVersionID).Error; err != nil {
		t.Fatal(err)
	}
	if code := keep(fenceState(2, "checkpoint"), "false"); code != http.StatusForbidden || a.keptCount(t) != 1 {
		t.Errorf("keeping the checkpoint after the final keep: %d with %d kept, want 403 and the final one only", code, a.keptCount(t))
	}
}

func testDeletedVersion(t *testing.T, final bool) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	t.Cleanup(func() { a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{}) })
	if code, refusal := a.upload(t, 1, final, "deleted"); code != http.StatusOK {
		t.Fatalf("the upload: %d %q", code, refusal)
	}
	// The bytes are still a state version, so there is nothing to keep.
	uploaded := fenceState(2, "deleted")
	sum := sha256.Sum256(uploaded)
	keep := func(body []byte) *httptest.ResponseRecorder {
		digest := sha256.Sum256(body)
		return a.keepFrom(t, bytes.NewReader(body), digest[:], runnercontract.ErrorCodeStateSuperseded, runnercontract.StateSequenceHeader, "1", runnercontract.StateFinalHeader, strconv.FormatBool(final))
	}
	if !bytes.Equal(sum[:], a.attemptOf(t).LastDigest) {
		t.Fatal("the stored version does not hold the bytes that were uploaded")
	}
	if rec := keep(uploaded); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stored":true`) || a.keptCount(t) != 0 {
		t.Errorf("keeping a state that is stored: %d %s with %d kept, want it answered as stored", rec.Code, rec.Body.String(), a.keptCount(t))
	}
	if err := a.db.Delete(&models.StateVersion{}, "id = ?", *a.attemptOf(t).LastVersionID).Error; err != nil {
		t.Fatal(err)
	}
	if code, refusal := a.upload(t, 1, final, "deleted"); code != http.StatusConflict || refusal != runnercontract.ErrorCodeStateSuperseded {
		t.Errorf("the upload sent again: %d %q, want 409 %s", code, refusal, runnercontract.ErrorCodeStateSuperseded)
	}
	complete := func() int {
		return a.do(t, a.token, http.MethodPost, "/jobs/"+a.runID+"/complete", runnercontract.JobCompleteRequest{
			RunnerID: a.runnerA1.ID.String(), Status: "completed", Attempt: 1, Phase: "apply",
		}, nil).Code
	}
	if code := complete(); code != http.StatusConflict {
		t.Errorf("completing the apply without its version: %d, want 409", code)
	}
	if rec := keep([]byte("another state")); final && rec.Code != http.StatusForbidden {
		t.Errorf("keeping another state after the final one: %d, want 403", rec.Code)
	}
	a.db.Where("run_id = ?", a.runID).Delete(&models.KeptState{})
	if rec := keep(uploaded); rec.Code != http.StatusOK || a.keptCount(t) != 1 {
		t.Errorf("keeping the state: %d with %d kept, want it kept", rec.Code, a.keptCount(t))
	}
}

// A state that is on its way when its run is settled is not refused: a token that is still valid,
// for a run that just ended, is held to the attempt's record like an expired one.
func TestUploadState_WithALiveTokenAfterTheRunWasSettled(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	now := time.Now()
	// The launcher's timeout report settled the run; the job token has not been revoked yet.
	if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"status": models.RunStatusErrored, "completed_at": now, "dispatched_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := repository.NewRunRepository(a.db).ReleaseStateLock(a.workspace(t), a.runID); err != nil {
		t.Fatal(err)
	}
	if code, refusal := a.upload(t, 1, false, "in-flight"); code != http.StatusOK {
		t.Fatalf("the upload of a run that was just settled: %d %q, want 200", code, refusal)
	}
	if !a.currentStateHas(t, "in-flight") {
		t.Error("the state that was on its way is not the workspace's current state")
	}
}

// An apply whose launcher was lost ends errored without a report. The state it left still becomes
// current when it arrives, and the run stays errored (AC-02).
func TestUploadState_AfterTheLauncherWasLost(t *testing.T) {
	a := startLateApply(t, setupClaimRouteFixture(t))
	if err := a.db.Model(&models.Runner{}).Where("id = ?", a.runnerA1.ID).Update("status", models.RunnerStatusOffline).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := repository.NewRunnerRepository(a.db).ApplyLostLauncherOutcomeFor([]uuid.UUID{a.runnerA1.ID}); err != nil {
		t.Fatal(err)
	}
	var lost models.Run
	if err := a.db.Take(&lost, "id = ?", a.runID).Error; err != nil || lost.Status != models.RunStatusErrored {
		t.Fatalf("the lost apply is %s, %v", lost.Status, err)
	}
	if err := a.keys.RevokeJobTokens(models.JobTypeTofuRun, a.runID); err != nil {
		t.Fatal(err)
	}
	if code, refusal := a.upload(t, 1, false, "lost-apply"); code != http.StatusOK {
		t.Fatalf("the lost apply's late upload: %d %q, want 200", code, refusal)
	}
	if !a.currentStateHas(t, "lost-apply") {
		t.Error("the lost apply's state is not the workspace's current state")
	}
	var after models.Run
	if err := a.db.Take(&after, "id = ?", a.runID).Error; err != nil || after.Status != models.RunStatusErrored {
		t.Errorf("the run is %s (%v) after its late state, want it left errored", after.Status, err)
	}
}

// farPast is a time more than the week after which an attempt keeps nothing any more.
func (a *lateApply) farPast() time.Time { return time.Now().Add(-8 * 24 * time.Hour) }

// A launcher that stopped a canceled run after its own restart reports that with its own key. The run
// leaves its dispatch and its lock, keeps its status, and its attempt stays open for a state that is
// still on its way (AC-11).
func TestCompleteJob_LauncherReportsTheStopOfACanceledRun(t *testing.T) {
	cancel := func(t *testing.T, a *lateApply) {
		t.Helper()
		if err := a.keys.RevokeJobTokens(models.JobTypeTofuRun, a.runID); err != nil {
			t.Fatal(err)
		}
		if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Updates(map[string]any{"status": models.RunStatusCancelled, "completed_at": time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		lock := models.StateLock{WorkspaceID: a.workspace(t), LockID: repository.RunStateLockID(a.runID), Operation: "apply", LockedBy: &a.runID, ExpiresAt: time.Now().Add(time.Hour)}
		if err := a.db.Where("workspace_id = ?", lock.WorkspaceID).FirstOrCreate(&lock).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.db.Where("workspace_id = ?", lock.WorkspaceID).Delete(&models.StateLock{}) })
	}
	report := func(a *lateApply) runnercontract.JobCompleteRequest {
		return runnercontract.JobCompleteRequest{
			RunnerID: a.runnerA1.ID.String(), Attempt: 1, Phase: "apply", Status: "failed", ExitCode: 1,
			ErrorMessage: "the job's placement was stopped after its launcher restarted", ReportedByLauncher: true,
		}
	}
	settled := func(t *testing.T, a *lateApply) (models.Run, bool) {
		t.Helper()
		var run models.Run
		if err := a.db.Take(&run, "id = ?", a.runID).Error; err != nil {
			t.Fatal(err)
		}
		var locks int64
		if err := a.db.Model(&models.StateLock{}).Where("workspace_id = ?", run.WorkspaceID).Count(&locks).Error; err != nil {
			t.Fatal(err)
		}
		return run, run.DispatchedAt == nil && locks == 0
	}

	t.Run("the canceled attempt", func(t *testing.T) {
		a := startLateApply(t, setupClaimRouteFixture(t))
		cancel(t, a)
		if rec := a.do(t, a.claimRouteFixture.token, http.MethodPost, "/jobs/"+a.runID+"/complete", report(a)); rec.Code != http.StatusConflict {
			t.Errorf("the report: %d %s, want the 409 of a job that is over", rec.Code, rec.Body)
		}
		run, done := settled(t, a)
		if !done || run.Status != models.RunStatusCancelled {
			t.Errorf("the run is %s, settled %t; want it canceled, no longer dispatched and its lock gone", run.Status, done)
		}
		if code, refusal := a.upload(t, 1, false, "late"); code != http.StatusOK || !a.currentStateHas(t, "late") {
			t.Errorf("the state that arrives after the report: %d %q, want it current", code, refusal)
		}
	})

	for _, tt := range []struct {
		name   string
		change func(*testing.T, *lateApply, *runnercontract.JobCompleteRequest)
	}{
		{"another attempt", func(_ *testing.T, _ *lateApply, r *runnercontract.JobCompleteRequest) { r.Attempt = 2 }},
		{"another phase", func(_ *testing.T, _ *lateApply, r *runnercontract.JobCompleteRequest) { r.Phase = "plan" }},
		{"another launcher's run", func(t *testing.T, a *lateApply, _ *runnercontract.JobCompleteRequest) {
			if err := a.db.Model(&models.Run{}).Where("id = ?", a.runID).Update("runner_id", a.runnerA2.ID).Error; err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name+" settles nothing", func(t *testing.T) {
			a := startLateApply(t, setupClaimRouteFixture(t))
			cancel(t, a)
			req := report(a)
			tt.change(t, a, &req)
			if rec := a.do(t, a.claimRouteFixture.token, http.MethodPost, "/jobs/"+a.runID+"/complete", req); rec.Code < 400 {
				t.Errorf("the report: %d, want it refused", rec.Code)
			}
			if run, done := settled(t, a); done || run.DispatchedAt == nil {
				t.Error("the run was settled by a report that is not its own")
			}
		})
	}
}
