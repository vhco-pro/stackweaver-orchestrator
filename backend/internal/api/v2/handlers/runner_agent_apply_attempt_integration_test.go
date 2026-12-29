// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

// The claim of an apply opens its attempt's record in the claim's own transaction, with the state
// deadline one hour past the run timeout. A plan writes no state and gets none.
func TestJobStart_AnApplyClaimOpensItsAttempt(t *testing.T) {
	f := setupClaimRouteFixture(t)
	for _, cfg := range startRouteCases {
		if cfg.kind != "tofu" {
			continue
		}
		t.Run(cfg.name, func(t *testing.T) {
			id, _ := f.seedStart(t, cfg)
			before := time.Now()
			start := f.expected(cfg)
			for range 2 { // the second start replays the claim
				if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+id+"/start", start); rec.Code != http.StatusOK {
					t.Fatalf("start = HTTP %d %s", rec.Code, rec.Body.String())
				}
			}
			var attempts []models.ApplyAttempt
			if err := f.db.Find(&attempts, "run_id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if cfg.phase != "apply" {
				if len(attempts) != 0 {
					t.Errorf("a %s claim opened %d apply attempts, want none", cfg.name, len(attempts))
				}
				return
			}
			if len(attempts) != 1 {
				t.Fatalf("%d apply attempts, want 1", len(attempts))
			}
			var workspace models.Workspace
			var run models.Run
			if err := f.db.Take(&run, "id = ?", id).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.Preload("Project.Organization").Take(&workspace, "id = ?", run.WorkspaceID).Error; err != nil {
				t.Fatal(err)
			}
			timeout := time.Duration(settings.EffectiveWorkspaceRunTimeout(&workspace, settings.RunTimeoutLimits(os.Getenv)).Value) * time.Second
			got := attempts[0]
			if got.Attempt != run.Attempt || got.LauncherID != f.runnerA1.ID || got.OrganizationID != f.orgA || got.WorkspaceID != run.WorkspaceID || got.ClosedAt != nil {
				t.Errorf("attempt = %+v, want attempt %d of launcher %s, open", got, run.Attempt, f.runnerA1.ID)
			}
			earliest, latest := before.Add(timeout+models.ApplyStateGrace), time.Now().Add(timeout+models.ApplyStateGrace)
			if got.StateDeadline.Before(earliest.Add(-time.Second)) || got.StateDeadline.After(latest.Add(time.Second)) {
				t.Errorf("state deadline = %s, want one hour past the %s timeout, between %s and %s", got.StateDeadline, timeout, earliest, latest)
			}
		})
	}
}
