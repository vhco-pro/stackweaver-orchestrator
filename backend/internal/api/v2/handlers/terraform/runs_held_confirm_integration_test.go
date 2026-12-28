// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestApplyHeldPlanRequiresApplyPermissionAndKeepsArtifact(t *testing.T) {
	f := setupRunCreateScope(t)
	planUser := models.User{ID: uuid.New(), ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	team := models.Team{ID: uuid.New(), Name: "plan-only", OrganizationID: f.orgA}
	for _, row := range []any{
		&planUser, &team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: planUser.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: planUser.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.workspace, Access: new("plan")},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	run := models.Run{
		WorkspaceID: f.workspace, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply,
		AutoApply: true, PlanCompletedAt: new(time.Now()), Attempt: 1,
		PlanExpiresAt: new(time.Now().Add(time.Hour)),
		PlanOutput:    models.PlanOutput{"DestroyCount": 1},
		StatusDetail:  "Held for confirmation: the plan destroys 1 resource.",
	}
	if err := f.db.Create(&run).Error; err != nil {
		t.Fatal(err)
	}
	input := models.RunnerPlanInput{RunID: run.ID, Attempt: 1, WorkspaceID: f.workspace}
	if err := f.db.Create(&input).Error; err != nil {
		t.Fatal(err)
	}
	artifact := models.RunnerPlanArtifact{ID: uuid.New(), RunID: run.ID, Attempt: 1, InputID: input.ID, Digest: make([]byte, 32), SizeBytes: 1}
	if err := f.db.Create(&artifact).Error; err != nil {
		t.Fatal(err)
	}
	stage := models.TaskStage{RunID: run.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPassed}
	if err := f.db.Create(&stage).Error; err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		who       uuid.UUID
		code      int
		wantState models.RunStatus
	}{
		{planUser.ID, http.StatusForbidden, models.RunStatusPlanned},
		{f.ownerID, http.StatusAccepted, models.RunStatusPreApplyRunning},
	} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs/"+run.ID+"/actions/apply", nil)
		req.Header.Set("X-Test-User", tc.who.String())
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("confirm = HTTP %d: %s, want HTTP %d", rec.Code, rec.Body.String(), tc.code)
		}
		var stored models.Run
		if err := f.db.Take(&stored, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		detail := run.StatusDetail
		if i == 1 {
			detail = ""
		}
		if stored.Status != tc.wantState || stored.StatusDetail != detail || stored.DispatchedAt != nil || (stored.PlanExpiresAt == nil) != (i == 1) {
			t.Errorf("run = %s, %q, dispatched %v, deadline %v, want %s, %q, unclaimed", stored.Status, stored.StatusDetail, stored.DispatchedAt, stored.PlanExpiresAt, tc.wantState, detail)
		}
	}
	// Model the pre-apply stage finishing after the original confirmation window.
	expired := time.Now().Add(-time.Minute)
	if err := f.db.Model(&run).Where("plan_expires_at IS NOT NULL").Updates(map[string]any{
		"plan_completed_at": expired.Add(-time.Hour), "plan_expires_at": expired,
	}).Error; err != nil {
		t.Fatal(err)
	}
	engine := runtask.NewEngine(f.runRepo, repository.NewTaskStageRepository(f.db))
	if err := engine.ContinueRun(&stage); err != nil {
		t.Fatal(err)
	}
	var continued models.Run
	if err := f.db.Take(&continued, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if continued.Status != models.RunStatusApplying {
		t.Errorf("confirmed run after pre-apply = %s, %q, want applying", continued.Status, continued.StatusDetail)
	}
	saved, found, err := f.runRepo.RunnerPlanArtifact(t.Context(), run.ID, 1)
	if err != nil || !found || saved.ID != artifact.ID || saved.InputID != input.ID || saved.ObjectKey() != artifact.ObjectKey() {
		t.Fatalf("the plan artifact changed after confirmation: %v, current artifact ID %s", err, saved.ID)
	}
}
