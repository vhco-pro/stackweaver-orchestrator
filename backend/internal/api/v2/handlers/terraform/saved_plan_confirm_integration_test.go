// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

// member adds a person of org A whose team may do level on the workspace's runs.
func (f *runCreateScopeFixture) member(t *testing.T, level string) uuid.UUID {
	t.Helper()
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "savedplan-" + sfx, Email: "savedplan-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "savedplan-" + sfx}
	custom := "custom"
	for _, row := range []any{
		user, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.workspace, Access: &custom, Runs: &level},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		for _, step := range []error{
			f.db.Delete(&models.TeamWorkspaceAccess{}, "team_id = ?", team.ID).Error,
			f.db.Delete(&models.TeamMember{}, "team_id = ?", team.ID).Error,
			f.db.Delete(&models.OrganizationMember{}, "user_id = ?", user.ID).Error,
			f.db.Delete(&models.Team{}, "id = ?", team.ID).Error,
			f.db.Delete(&models.User{}, "id = ?", user.ID).Error,
		} {
			if step != nil {
				t.Error(step)
			}
		}
	})
	return user.ID
}

func (f *runCreateScopeFixture) seedRun(t *testing.T, run models.Run) *models.Run {
	t.Helper()
	run.WorkspaceID, run.Operation, run.ConfigurationVersionID = f.workspace, models.RunOperationPlanAndApply, &f.baseline
	if err := f.db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	return &run
}

func (f *runCreateScopeFixture) confirm(t *testing.T, id string, user uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs/"+id+"/actions/apply", nil)
	req.Header.Set("X-Test-User", user.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestSavedPlanConfirm(t *testing.T) {
	f := setupRunCreateScope(t)
	applier, planner := f.member(t, "apply"), f.member(t, "plan")
	saved := f.seedRun(t, models.Run{SavePlan: true, Status: models.RunStatusPlannedAndSaved, CreatedBy: &f.ownerID})
	blocker := f.seedRun(t, models.Run{Status: models.RunStatusPreApplyRunning})
	runs := repository.NewRunRepository(f.db)
	status := func() models.RunStatus {
		t.Helper()
		var run models.Run
		if err := f.db.Take(&run, "id = ?", saved.ID).Error; err != nil {
			t.Fatal(err)
		}
		return run.Status
	}

	if rec := f.confirm(t, saved.ID, planner); rec.Code != http.StatusForbidden {
		t.Errorf("confirming with plan permission = %d %s, want 403", rec.Code, rec.Body.String())
	}
	rec := f.confirm(t, saved.ID, applier)
	var refused struct {
		Errors []struct {
			Detail string
			Meta   struct {
				Blocking string `json:"blocking-run-id"`
			}
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &refused); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusConflict || len(refused.Errors) != 1 || refused.Errors[0].Meta.Blocking != blocker.ID {
		t.Fatalf("confirming behind a started run = %d %s, want 409 naming %s", rec.Code, rec.Body.String(), blocker.ID)
	}
	if want := "Run " + blocker.ID + " blocks this action."; refused.Errors[0].Detail != want {
		t.Errorf("confirmation refusal detail = %q, want %q", refused.Errors[0].Detail, want)
	}
	if got := status(); got != models.RunStatusPlannedAndSaved {
		t.Fatalf("refused saved plan = %s, want it unchanged", got)
	}

	if ok, err := runs.Cancel(blocker.ID, []models.RunStatus{models.RunStatusPreApplyRunning}); err != nil || !ok {
		t.Fatalf("canceling the blocking run: %t, %v", ok, err)
	}
	if rec := f.confirm(t, saved.ID, applier); rec.Code != http.StatusAccepted {
		t.Fatalf("repeating the confirmation = %d %s, want 202", rec.Code, rec.Body.String())
	}
	if got := status(); got != models.RunStatusApplying {
		t.Fatalf("confirmed saved plan = %s, want applying", got)
	}
	if rec := f.confirm(t, saved.ID, applier); rec.Code != http.StatusConflict {
		t.Errorf("confirming twice = %d %s, want 409", rec.Code, rec.Body.String())
	}
	current, err := runs.GetCurrentByWorkspaceIDs([]string{f.workspace})
	if err != nil || current[f.workspace] == nil || current[f.workspace].ID != saved.ID {
		t.Errorf("current run = %+v, %v, want %s", current[f.workspace], err, saved.ID)
	}
	next := f.seedRun(t, models.Run{Status: models.RunStatusPending})
	positions, err := runs.QueuePositions([]string{next.ID})
	if err != nil || positions[next.ID].Blocker != saved.ID {
		t.Errorf("position of the next run = %+v, %v, want it behind %s", positions[next.ID], err, saved.ID)
	}
}

// The confirmation ends a saved plan whose deadline passed, before any sweep saw it, and it does so even
// while another run is started.
func TestSavedPlanConfirmAfterItsDeadline(t *testing.T) {
	f := setupRunCreateScope(t)
	planned, expired := time.Now().Add(-3*time.Hour), time.Now().Add(-time.Hour)
	saved := f.seedRun(t, models.Run{
		SavePlan: true, Status: models.RunStatusPlannedAndSaved, PlanCompletedAt: &planned, PlanExpiresAt: &expired,
	})
	f.seedRun(t, models.Run{Status: models.RunStatusPlanned})
	if rec := f.confirm(t, saved.ID, f.ownerID); rec.Code != http.StatusConflict {
		t.Fatalf("confirming an expired saved plan = %d %s, want 409", rec.Code, rec.Body.String())
	}
	var run models.Run
	if err := f.db.Take(&run, "id = ?", saved.ID).Error; err != nil {
		t.Fatal(err)
	}
	if run.Status != models.RunStatusDiscarded || run.StatusDetail != "Discarded: the plan was not confirmed within 2 hours." || run.SavedPlanConfirmedAt != nil {
		t.Errorf("expired saved plan = %s, %q, confirmed at %v", run.Status, run.StatusDetail, run.SavedPlanConfirmedAt)
	}
}

// The dashboard's waiting-for-confirmation count includes a waiting saved plan.
func TestSavedPlanIsAwaitingApproval(t *testing.T) {
	f := setupRunCreateScope(t)
	f.seedRun(t, models.Run{SavePlan: true, Status: models.RunStatusPlannedAndSaved})
	now := time.Now()
	counts, err := repository.NewDashboardRepository(f.db).OrgSummariesScoped([]uuid.UUID{f.orgA}, now, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if counts[f.orgA] == nil || counts[f.orgA].AwaitingApproval != 1 {
		t.Errorf("dashboard counts = %+v, want one run awaiting approval", counts[f.orgA])
	}
}

func (f *runCreateScopeFixture) savedRun(t *testing.T, id string) models.Run {
	t.Helper()
	var run models.Run
	if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return run
}

// A confirmed saved plan goes on to its apply once its pre-apply stage passes or is overridden: it is
// itself the workspace's started run and does not wait for itself.
func TestSavedPlanConfirmThroughPreApplyStage(t *testing.T) {
	for name, tc := range map[string]struct {
		stage    string
		finish   func(*runCreateScopeFixture, *runtask.Engine, *models.TaskStage) error
		blocked  bool
		expected models.RunStatus
	}{
		"passed": {
			stage:    models.TaskStageStatusPassed,
			finish:   func(_ *runCreateScopeFixture, e *runtask.Engine, s *models.TaskStage) error { return e.ContinueRun(s) },
			expected: models.RunStatusApplying,
		},
		"overridden": {
			stage: models.TaskStageStatusAwaitingOverride,
			finish: func(f *runCreateScopeFixture, e *runtask.Engine, s *models.TaskStage) error {
				return e.OverrideStage(s, f.ownerID, "")
			},
			expected: models.RunStatusApplying,
		},
		"behind another started run": {
			stage:    models.TaskStageStatusPassed,
			finish:   func(_ *runCreateScopeFixture, e *runtask.Engine, s *models.TaskStage) error { return e.ContinueRun(s) },
			blocked:  true,
			expected: models.RunStatusPreApplyRunning,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupRunCreateScope(t)
			saved := f.seedRun(t, models.Run{
				SavePlan: true, Status: models.RunStatusPlannedAndSaved, PlanOutput: models.PlanOutput{"AddCount": 1},
			})
			stage := models.TaskStage{RunID: saved.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPending}
			if err := f.db.Create(&stage).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(&models.TaskStage{}, "id = ?", stage.ID).Error; err != nil {
					t.Error(err)
				}
			})
			if rec := f.confirm(t, saved.ID, f.ownerID); rec.Code != http.StatusAccepted {
				t.Fatalf("confirming = %d %s, want 202", rec.Code, rec.Body.String())
			}
			if got := f.savedRun(t, saved.ID).Status; got != models.RunStatusPreApplyRunning {
				t.Fatalf("confirmed saved plan = %s, want pre_apply_running", got)
			}
			var blocker *models.Run
			if tc.blocked {
				blocker = f.seedRun(t, models.Run{Status: models.RunStatusPlanned})
			}
			stage.Status = tc.stage
			if err := f.db.Model(&stage).Update("status", tc.stage).Error; err != nil {
				t.Fatal(err)
			}
			err := tc.finish(f, runtask.NewEngine(f.runRepo, repository.NewTaskStageRepository(f.db)), &stage)
			var refusal *repository.WorkspaceRunBlocker
			switch {
			case blocker == nil && err != nil:
				t.Errorf("continuing = %v", err)
			case blocker != nil && (!errors.As(err, &refusal) || refusal.RunID != blocker.ID):
				t.Errorf("continuing behind a started run = %v, want a refusal naming %s", err, blocker.ID)
			}
			if got := f.savedRun(t, saved.ID).Status; got != tc.expected {
				t.Errorf("saved plan = %s, want %s", got, tc.expected)
			}
		})
	}
}

// A confirmation meets a discard: one of them decides, and the run shows which.
func TestSavedPlanConfirmAgainstDiscard(t *testing.T) {
	f := setupRunCreateScope(t)
	f.router.POST("/api/v2/runs/:id/actions/discard", f.handler.Discard)
	for range 20 {
		saved := f.seedRun(t, models.Run{SavePlan: true, Status: models.RunStatusPlannedAndSaved})
		gate := make(chan struct{})
		act := func(action string) <-chan *httptest.ResponseRecorder {
			answer := make(chan *httptest.ResponseRecorder, 1)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs/"+saved.ID+"/actions/"+action, nil)
			go func() {
				<-gate
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				answer <- rec
			}()
			return answer
		}
		confirming, discarding := act("apply"), act("discard")
		close(gate)
		confirmed, discarded := <-confirming, <-discarding

		run := f.savedRun(t, saved.ID)
		switch {
		case confirmed.Code == http.StatusAccepted && discarded.Code == http.StatusConflict:
			if run.Status != models.RunStatusApplying || run.SavedPlanConfirmedAt == nil {
				t.Fatalf("confirmed run = %s, confirmed at %v", run.Status, run.SavedPlanConfirmedAt)
			}
			if ok, err := f.runRepo.Cancel(saved.ID, []models.RunStatus{models.RunStatusApplying}); err != nil || !ok {
				t.Fatalf("ending the confirmed run: %t, %v", ok, err)
			}
		case confirmed.Code == http.StatusConflict && discarded.Code == http.StatusAccepted:
			if run.Status != models.RunStatusDiscarded || run.SavedPlanConfirmedAt != nil {
				t.Fatalf("discarded run = %s, confirmed at %v", run.Status, run.SavedPlanConfirmedAt)
			}
		default:
			t.Fatalf("confirmation = %d %s, discard = %d %s, want exactly one accepted",
				confirmed.Code, confirmed.Body, discarded.Code, discarded.Body)
		}
	}
}
