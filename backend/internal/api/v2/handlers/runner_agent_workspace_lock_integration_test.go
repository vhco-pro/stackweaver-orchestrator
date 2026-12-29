// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A locked workspace's state is written by nobody but the user who holds the lock (#1450): a run that
// writes state does not start on it, a person cannot take the lock from a run that is applying, and a
// state upload that arrives without the state lock is refused.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// seedLocker is a person who may lock workspaces.
func (f *agentPrepFixture) seedLocker(t *testing.T) uuid.UUID {
	t.Helper()
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "locker-" + sfx, Email: "locker-" + sfx + "@test.local"}
	if err := f.db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", user.ID).Delete(&models.User{}) })
	return user.ID
}

func (f *agentPrepFixture) lockWorkspace(t *testing.T, ws string, by uuid.UUID) {
	t.Helper()
	if ok, err := repository.NewWorkspaceRepository(f.db).Lock(ws, repository.LockHolder{UserID: by}, "freeze", time.Now()); err != nil || !ok {
		t.Fatalf("locking the workspace: %v, %v", ok, err)
	}
}

// holdState takes the state lock for run, as the claim of its phase does.
func (f *agentPrepFixture) holdState(t *testing.T, run *models.Run) {
	t.Helper()
	holder := run.ID
	if err := repository.NewStateLockRepository(f.db).AcquireLock(&models.StateLock{
		WorkspaceID: run.WorkspaceID, LockID: repository.RunStateLockID(run.ID), Operation: string(run.Operation), LockedBy: &holder, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateLock{}) })
}

func (f *agentPrepFixture) stateVersions(t *testing.T, ws string) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", ws).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWorkspaceLock_RunsThatWriteStateDoNotStart(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.attemptRouter()
	by := f.seedLocker(t)
	cases := []struct {
		name   string
		op     models.RunOperation
		status models.RunStatus
		want   int
	}{
		{"plan of a plan-and-apply run", models.RunOperationPlanAndApply, models.RunStatusPending, http.StatusConflict},
		{"apply of a plan-and-apply run", models.RunOperationPlanAndApply, models.RunStatusApplying, http.StatusConflict},
		{"plan of a destroy run", models.RunOperationDestroy, models.RunStatusPending, http.StatusConflict},
		{"apply of a destroy run", models.RunOperationDestroy, models.RunStatusApplying, http.StatusConflict},
		{"plan-only run", models.RunOperationPlanOnly, models.RunStatusPending, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
				Updates(map[string]any{"status": tc.status, "operation": tc.op}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateLock{}) })
			f.lockWorkspace(t, run.WorkspaceID, by)
			start := func() int {
				return runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()}).Code
			}
			if code := start(); code != tc.want {
				t.Fatalf("start on the locked workspace: %d, want %d", code, tc.want)
			}
			if tc.want == http.StatusOK {
				return
			}
			var got models.Run
			if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.status || got.DispatchedAt != nil || got.RunnerID != nil {
				t.Errorf("the refused start left the run %s, dispatched at %v, reserved by %v; want it waiting and unreserved", got.Status, got.DispatchedAt, got.RunnerID)
			}
			if ok, err := repository.NewWorkspaceRepository(f.db).Unlock(run.WorkspaceID, &repository.LockHolder{UserID: by}); err != nil || !ok {
				t.Fatalf("unlock: %v, %v", ok, err)
			}
			if code := start(); code != http.StatusOK {
				t.Errorf("start after the unlock: %d, want 200", code)
			}
		})
	}
}

// A run that loses the race for its workspace's state gives its launcher the slot back.
func TestJobStart_BehindAnotherRunReleasesTheReservation(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.attemptRouter()
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
		Updates(map[string]any{"status": models.RunStatusPending, "operation": models.RunOperationPlanAndApply}).Error; err != nil {
		t.Fatal(err)
	}
	ahead := *run
	ahead.ID, ahead.Operation = "run-ahead"+uuid.NewString()[:8], models.RunOperationPlanAndApply
	f.holdState(t, &ahead)
	rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()})
	if rec.Code != http.StatusConflict {
		t.Fatalf("start behind another run: %d %s, want 409", rec.Code, rec.Body.String())
	}
	var got models.Run
	if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.RunnerID != nil || got.Status != models.RunStatusPending {
		t.Errorf("the refused run is %s, reserved by %v; want it pending and unreserved", got.Status, got.RunnerID)
	}
}

// The whole sequence of a cancelled apply: nobody can lock the workspace until its last state is in.
func TestWorkspaceLock_WaitsForTheStateOfACanceledApply(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	by := f.seedLocker(t)
	run := f.seedApplyingRun(t)
	f.holdState(t, run)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	workspaces := repository.NewWorkspaceRepository(f.db)
	refused := func(when string) {
		t.Helper()
		if ok, err := workspaces.Lock(run.WorkspaceID, repository.LockHolder{UserID: by}, "", time.Now()); ok || !errors.Is(err, repository.ErrWorkspaceLockedByRun) {
			t.Fatalf("lock %s: %v, %v; want ErrWorkspaceLockedByRun", when, ok, err)
		}
	}
	refused("while the run applies")
	f.cancelAsTheAPIDoes(t, run.ID)
	refused("while the canceled apply has not reported")

	base := "/api/v2/runner/jobs/" + run.ID
	for _, call := range []jobDataCall{
		{method: http.MethodPost, path: base + "/state", body: f.stateUpload()},
		{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "canceled", "exit_code": 1}},
	} {
		if code, ecode, body := f.doJobData(t, r, "job", call); code != http.StatusOK {
			t.Fatalf("%s: status %d code %q, want 200 (%s)", call.path, code, ecode, body)
		}
	}
	if n := f.stateVersions(t, run.WorkspaceID); n != 1 {
		t.Errorf("state versions = %d, want the canceled apply's one", n)
	}
	f.lockWorkspace(t, run.WorkspaceID, by)
}

func TestWorkspaceLock_StateUploadNeedsTheLock(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	by := f.seedLocker(t)
	other := "run-another0000000"

	cases := []struct {
		name string
		hold func(t *testing.T, run *models.Run)
		want int
	}{
		{"held by the run", f.holdState, http.StatusOK},
		{"locked by a person", func(t *testing.T, run *models.Run) {
			t.Helper()
			// Written directly: Lock refuses a workspace whose run is applying, and this is the backstop
			// for a run that lost its state lock.
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).
				Updates(map[string]any{"locked": true, "locked_by": by, "locked_at": time.Now()}).Error; err != nil {
				t.Fatal(err)
			}
		}, http.StatusConflict},
		{"held by another run", func(t *testing.T, run *models.Run) {
			t.Helper()
			lock := &models.StateLock{WorkspaceID: run.WorkspaceID, LockID: repository.RunStateLockID(other), Operation: "plan-and-apply", LockedBy: &other, ExpiresAt: time.Now().Add(time.Hour)}
			if err := f.db.Create(lock).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("workspace_id = ?", run.WorkspaceID).Delete(&models.StateLock{}) })
		}, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := f.seedApplyingRun(t)
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			if tc.want != http.StatusOK {
				// The run gave its hold up, as after a force-cancel.
				if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("holds_state", false).Error; err != nil {
					t.Fatal(err)
				}
			}
			tc.hold(t, run)
			call := jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()}
			code, ecode, body := f.doJobData(t, r, "job", call)
			if code != tc.want {
				t.Errorf("state upload: %d, want %d (%s)", code, tc.want, body)
			}
			if code == http.StatusConflict && ecode != runnercontract.ErrorCodeStateHeld {
				t.Errorf("refusal code = %q, want %q", ecode, runnercontract.ErrorCodeStateHeld)
			}
			want := int64(0)
			if tc.want == http.StatusOK {
				want = 1
			}
			if n := f.stateVersions(t, run.WorkspaceID); n != want {
				t.Errorf("state versions = %d, want %d", n, want)
			}
		})
	}
}

// A run that applies on its own after a long plan starts its wait for a launcher when the plan ends.
func TestJobComplete_AnAutoAppliedRunQueuesAgain(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"operation": models.RunOperationPlanAndApply, "auto_apply_after_plan": true, "auto_apply": true,
		"dispatched_at": time.Now(), "claimed_phase": "plan", "claimed_run_type": "plan", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	call := jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/complete", body: map[string]any{
		"runner_id": f.runnerA1.ID.String(), "status": "completed", "phase": "plan", "has_changes": true, "resource_additions": 1,
	}}
	if code, _, body := f.doJobData(t, r, "job", call); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	var got models.Run
	if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != models.RunStatusApplying || got.QueuedAt == nil {
		t.Errorf("the planned run is %s, queued at %v; want applying with a new queue time", got.Status, got.QueuedAt)
	}
}

// A plan never saves state: its executor does not try, and the API does not take one.
func TestStateUpload_NotFromAPlan(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	for _, op := range []models.RunOperation{models.RunOperationPlanOnly, models.RunOperationPlanAndApply} {
		t.Run(string(op), func(t *testing.T) {
			run := f.seedRun(t, f.runnerA1)
			if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).
				Updates(map[string]any{"operation": op, "dispatched_at": time.Now(), "claimed_phase": "plan"}).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			code, _, body := f.doJobData(t, r, "job", jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()})
			if code != http.StatusForbidden || f.stateVersions(t, run.WorkspaceID) != 0 {
				t.Errorf("state upload from a plan: %d %s, want 403 and no state version", code, body)
			}
		})
	}
}

// The deadline a launcher is given with its job token is recorded, and a later, shorter one does not
// replace it: the launcher that got the first may still be counting (#1450).
func TestJobToken_RecordsTheApplysLatestDeadline(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	deadline := func(timeout int) time.Time {
		t.Helper()
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_timeout", timeout).Error; err != nil {
			t.Fatal(err)
		}
		if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
			t.Fatalf("mint: %d", code)
		}
		var got models.Run
		if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got.ApplyDeadline == nil {
			t.Fatal("no deadline was recorded for the apply")
		}
		return *got.ApplyDeadline
	}
	first := deadline(8 * 3600)
	if left := time.Until(first); left < 7*time.Hour || left > 8*time.Hour {
		t.Errorf("deadline in %s, want the 8 hours the launcher was given", left)
	}
	if second := deadline(600); !second.Equal(first) {
		t.Errorf("lowering the timeout moved the deadline from %s to %s", first, second)
	}
}
