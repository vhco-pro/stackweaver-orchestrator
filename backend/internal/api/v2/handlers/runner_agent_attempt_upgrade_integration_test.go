// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// An apply that was already running when the API was upgraded has no attempt record. Its first state
// request creates one, from the claim the run records: an active apply claim with the token's attempt
// and launcher. A run that is applying without such a claim gets none.
func TestUploadState_ARunningApplyWithoutARecordGetsOne(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	t.Cleanup(func() { f.db.Where("run_id = ?", run.ID).Delete(&models.ApplyAttempt{}) })
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	var none int64
	if err := f.db.Model(&models.ApplyAttempt{}).Where("run_id = ?", run.ID).Count(&none).Error; err != nil || none != 0 {
		t.Fatalf("%d attempt records before the first state request (%v), want none", none, err)
	}
	upload := jobDataCall{method: http.MethodPost, path: "/api/v2/runner/jobs/" + run.ID + "/state", body: f.stateUpload()}
	if code, _, body := f.doJobData(t, r, "job", upload); code != http.StatusOK {
		t.Fatalf("state upload: %d %s", code, body)
	}
	var attempts []models.ApplyAttempt
	if err := f.db.Find(&attempts, "run_id = ?", run.ID).Error; err != nil || len(attempts) != 1 {
		t.Fatalf("%d attempt records after the first state request (%v), want 1", len(attempts), err)
	}
	if got := attempts[0]; got.Attempt != 1 || got.LauncherID != f.runnerA1.ID || got.OrganizationID != f.orgA || got.WorkspaceID != run.WorkspaceID || got.ClosedAt != nil {
		t.Errorf("attempt = %+v, want attempt 1 of launcher %s, open", got, f.runnerA1.ID)
	}
}
