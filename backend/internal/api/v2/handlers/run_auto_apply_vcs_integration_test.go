//go:build integration

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A run's own auto-apply decides whether its plan applies without a confirmation, on a VCS
// workspace too. TFE: a run's `auto-apply` "defaults to the Workspace.AutoApply setting", so an
// explicit false holds on a workspace that auto-applies. A run a VCS provider triggers stores the
// workspace's setting when it is created.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestCompleteRunPhase_VCSRunKeepsItsOwnAutoApply|TestCapturedPushRunStoresTheWorkspaceAutoApply'

package handlers

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
)

func TestCompleteRunPhase_VCSRunKeepsItsOwnAutoApply(t *testing.T) {
	f := setupOrgVersionFixture(t)
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatal(err)
	}
	org := f.createOrg(t, "vcsautoapply-"+f.sfx)
	ws := f.workspaceIn(t, org, "vcsautoapply-ws", "")
	if err := f.db.Model(ws).Update("auto_apply", true).Error; err != nil {
		t.Fatal(err)
	}
	h := &RunnerAgentHandler{db: f.db}

	vcs := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs"}
	if err := f.db.Create(vcs).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Where("id = ?", vcs.ID).Delete(&models.ConfigurationVersion{}).Error; err != nil {
			t.Errorf("cleanup configuration version: %v", err)
		}
	})

	changes := models.PlanOutput{"format_version": "1.2", "AddCount": float64(1), "resource_changes": []any{
		map[string]any{"change": map[string]any{"actions": []any{"create"}}},
	}}
	for _, tc := range []struct {
		name      string
		op        models.RunOperation
		autoApply bool
		want      models.RunStatus
	}{
		{name: "a destroy created with auto-apply false waits for confirmation", op: models.RunOperationDestroy, want: models.RunStatusPlanned},
		{name: "a run created with auto-apply false waits for confirmation", op: models.RunOperationPlanAndApply, want: models.RunStatusPlanned},
		{name: "a run that stores auto-apply applies", op: models.RunOperationPlanAndApply, autoApply: true, want: models.RunStatusApplying},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &models.Run{
				WorkspaceID: ws.ID, ConfigurationVersionID: &vcs.ID, Status: models.RunStatusPlanning, Operation: tc.op,
				AutoApplyAfterPlan: true, AutoApply: tc.autoApply, PlanOutput: changes,
			}
			if err := f.db.Create(run).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Where("id = ?", run.ID).Delete(&models.Run{}).Error; err != nil {
					t.Errorf("cleanup run: %v", err)
				}
			})
			if err := h.completeRunPhase(t.Context(), run, "plan", time.Now()); err != nil {
				t.Fatalf("completeRunPhase: %v", err)
			}
			if run.Status != tc.want {
				t.Errorf("status %s, want %s", run.Status, tc.want)
			}
		})
	}
}

// A push a VCS provider delivers queues a run that stores the workspace's auto-apply; a pull
// request's speculative plan stores none. Webhook captures still queue when storage is at quota.
func TestCapturedPushRunStoresTheWorkspaceAutoApply(t *testing.T) {
	f := setupCapture(t)
	f.org.StorageQuota = new(int64(1024))
	if err := f.db.Model(f.org).UpdateColumn("storage_quota", f.org.StorageQuota).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.org.ID, TotalBytes: 1024, MeasuredAt: &now}
	if err := f.db.Create(&snapshot).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&snapshot).Error; err != nil {
			t.Errorf("removing the storage snapshot: %v", err)
		}
	})
	for _, tc := range []struct {
		name        string
		commit      string
		workspace   bool
		speculative bool
		want        bool
		wantStatus  models.RunStatus
	}{
		{name: "push to a workspace that auto-applies", commit: captureHead, workspace: true, want: true, wantStatus: models.RunStatusApplying},
		{name: "push to a workspace that does not", commit: captureNext, wantStatus: models.RunStatusPlanned},
		{name: "pull request on a workspace that auto-applies", commit: captureHead, workspace: true, speculative: true, wantStatus: models.RunStatusPlannedAndFinished},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := *f.wsApp
			ws.AutoApply = tc.workspace
			if err := f.db.Model(&ws).UpdateColumn("auto_apply", tc.workspace).Error; err != nil {
				t.Fatal(err)
			}
			spec := captureSpec{commit: tc.commit, sourceBranch: "main", speculative: tc.speculative}
			if tc.speculative {
				spec.fetchRef, spec.sourceBranch, spec.prNumber = "refs/pull/71/head", "feature", 71
			}
			run, created, err := f.handler.queueCapturedRun(t.Context(), &ws, spec, nil)
			if err != nil || !created {
				t.Fatalf("queueCapturedRun: created %v, %v", created, err)
			}
			if run.ConfigurationVersionID == nil {
				t.Fatal("capture queued a run without its configuration version")
			}
			var stored models.Run
			if err := f.db.First(&stored, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.AutoApply != tc.want {
				t.Errorf("stored auto-apply %v, want %v", stored.AutoApply, tc.want)
			}
			if stored.AutoApplyExplicit {
				t.Error("VCS capture stored an explicit approval")
			}
			if err := f.db.Model(&ws).UpdateColumn("auto_apply", !tc.workspace).Error; err != nil {
				t.Fatal(err)
			}
			stored.PlanOutput = models.PlanOutput{"format_version": "1.2", "AddCount": float64(1)}
			h := &RunnerAgentHandler{db: f.db}
			if err := h.completeRunPhase(t.Context(), &stored, "plan", time.Now()); err != nil {
				t.Fatal(err)
			}
			if stored.Status != tc.wantStatus {
				t.Errorf("plan status after editing the workspace = %s, want %s", stored.Status, tc.wantStatus)
			}
		})
	}
}
