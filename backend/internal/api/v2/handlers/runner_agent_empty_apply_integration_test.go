// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a finished plan leads to, through the plan's completion and, for a run with a post-plan
// stage, the run-task engine's continuation once that stage passes.
//
// A run created with allow-empty-apply applies a plan with no changes (#1076). TFE: the attribute
// "specifies whether Terraform can apply the run even when the plan contains no changes", and
// "empty apply runs will always auto-apply". Only a plan that the executor read back and that shows
// no change counts as empty: a plan whose JSON could not be read is no evidence, and such a run
// errors with a message saying it was not applied. Without the
// attribute, a no-change plan ends at planned_and_finished; a plan-only run never applies.
//
// An automatic apply, an empty apply included, waits for a configured pre-apply stage, as a
// confirmed one does. A run on a speculative configuration version never applies, whatever the run
// or the workspace says about auto-apply (#1227, the owner's #1078 decision).
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestCompleteRunPhase_AllowEmptyApply

//go:build integration

package handlers

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func TestCompleteRunPhase_AllowEmptyApply(t *testing.T) {
	f := setupOrgVersionFixture(t)
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatal(err)
	}
	org := f.createOrg(t, "emptyapply-"+f.sfx)
	ws := f.workspaceIn(t, org, "emptyapply-ws", "")
	h := &RunnerAgentHandler{db: f.db}
	engine := runtask.NewEngine(repository.NewRunRepository(f.db), repository.NewTaskStageRepository(f.db))

	speculative := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Speculative: true}
	if err := f.db.Create(speculative).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Where("id = ?", speculative.ID).Delete(&models.ConfigurationVersion{}).Error; err != nil {
			t.Errorf("cleanup configuration version: %v", err)
		}
	})

	// The counts are what the completion stores beside the plan JSON (completeRunClaim).
	empty := models.PlanOutput{"format_version": "1.2", "AddCount": float64(0)}
	changes := models.PlanOutput{"format_version": "1.2", "AddCount": float64(1), "resource_changes": []any{
		map[string]any{"change": map[string]any{"actions": []any{"create"}}},
	}}
	// A state-only change: OpenTofu's `removed` block with lifecycle destroy = false forgets a
	// resource, which no count records.
	forget := models.PlanOutput{"format_version": "1.2", "AddCount": float64(0), "ChangeCount": float64(0), "DestroyCount": float64(0), "resource_changes": []any{
		map[string]any{"change": map[string]any{"actions": []any{"forget"}}},
	}}
	// A moved block and an import block change only the state, with no-op actions and zero counts.
	moved := models.PlanOutput{"format_version": "1.2", "AddCount": float64(0), "ChangeCount": float64(0), "DestroyCount": float64(0), "resource_changes": []any{
		map[string]any{"address": "aws_s3_bucket.new", "previous_address": "aws_s3_bucket.old", "change": map[string]any{"actions": []any{"no-op"}}},
	}}
	imported := models.PlanOutput{"format_version": "1.2", "AddCount": float64(0), "ChangeCount": float64(0), "DestroyCount": float64(0), "resource_changes": []any{
		map[string]any{"address": "aws_instance.web", "change": map[string]any{"actions": []any{"no-op"}, "importing": map[string]any{"id": "i-123"}}},
	}}
	pa, po, de := models.RunOperationPlanAndApply, models.RunOperationPlanOnly, models.RunOperationDestroy
	cases := []struct {
		name            string
		op              models.RunOperation
		allowEmptyApply bool
		autoApply       bool
		speculative     bool
		plan            models.PlanOutput
		stages          []string
		want            models.RunStatus
		// wantAfterPostPlan is the status once the post-plan stage passed, for a run with one.
		wantAfterPostPlan models.RunStatus
	}{
		{name: "no changes without allow-empty-apply finishes", op: pa, plan: empty, want: models.RunStatusPlannedAndFinished},
		{name: "no changes with allow-empty-apply applies without confirmation", op: pa, allowEmptyApply: true, plan: empty, want: models.RunStatusApplying},
		{name: "a destroy with nothing to destroy and allow-empty-apply applies", op: de, allowEmptyApply: true, plan: empty, want: models.RunStatusApplying},
		{name: "a plan-only run never applies", op: po, allowEmptyApply: true, autoApply: true, plan: empty, want: models.RunStatusPlannedAndFinished},
		{name: "changes with allow-empty-apply still wait for confirmation", op: pa, allowEmptyApply: true, plan: changes, want: models.RunStatusPlanned},
		{name: "an unread plan is no evidence of an empty plan, and the run says so", op: pa, allowEmptyApply: true, plan: nil, want: models.RunStatusErrored},
		{name: "an unread plan without allow-empty-apply finishes as before", op: pa, plan: nil, want: models.RunStatusPlannedAndFinished},
		{
			name: "an empty apply waits for a pre-apply stage", op: pa, allowEmptyApply: true, plan: empty,
			stages: []string{models.TaskStagePreApply}, want: models.RunStatusPreApplyRunning,
		},
		{
			name: "an auto-apply waits for a pre-apply stage", op: pa, autoApply: true, plan: changes,
			stages: []string{models.TaskStagePreApply}, want: models.RunStatusPreApplyRunning,
		},
		{
			name: "an empty apply after a post-plan stage applies", op: pa, allowEmptyApply: true, plan: empty,
			stages: []string{models.TaskStagePostPlan}, want: models.RunStatusPostPlanRunning, wantAfterPostPlan: models.RunStatusApplying,
		},
		{
			name: "an empty apply after a post-plan stage waits for a pre-apply stage", op: pa, allowEmptyApply: true, plan: empty,
			stages:            []string{models.TaskStagePostPlan, models.TaskStagePreApply},
			want:              models.RunStatusPostPlanRunning,
			wantAfterPostPlan: models.RunStatusPreApplyRunning,
		},
		{
			name: "a destroy on a speculative configuration version never applies", op: de, autoApply: true, speculative: true, plan: changes,
			want: models.RunStatusPlannedAndFinished,
		},
		{
			name: "a destroy on a speculative configuration version never applies after a post-plan stage", op: de, autoApply: true, speculative: true, plan: changes,
			stages: []string{models.TaskStagePostPlan}, want: models.RunStatusPostPlanRunning, wantAfterPostPlan: models.RunStatusPlannedAndFinished,
		},
		{name: "a state-only change auto-applies", op: pa, autoApply: true, plan: forget, want: models.RunStatusApplying},
		{name: "a move with allow-empty-apply waits for confirmation", op: pa, allowEmptyApply: true, plan: moved, want: models.RunStatusPlanned},
		{name: "an import with allow-empty-apply waits for confirmation", op: pa, allowEmptyApply: true, plan: imported, want: models.RunStatusPlanned},
		{name: "a move without allow-empty-apply waits for confirmation", op: pa, plan: moved, want: models.RunStatusPlanned},
		{
			name: "a state-only change auto-applies after a post-plan stage", op: pa, autoApply: true, plan: forget,
			stages: []string{models.TaskStagePostPlan}, want: models.RunStatusPostPlanRunning, wantAfterPostPlan: models.RunStatusApplying,
		},
		{
			name: "an empty destroy on a speculative configuration version never applies", op: de, allowEmptyApply: true, speculative: true, plan: empty,
			want: models.RunStatusPlannedAndFinished,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := &models.Run{
				WorkspaceID: ws.ID, Status: models.RunStatusPlanning, Operation: tc.op,
				AutoApplyAfterPlan: tc.op != po, AutoApply: tc.autoApply,
				AllowEmptyApply: tc.allowEmptyApply, PlanOutput: tc.plan,
			}
			if tc.speculative {
				run.ConfigurationVersionID = &speculative.ID
			}
			if err := f.db.Create(run).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Where("run_id = ?", run.ID).Delete(&models.TaskStage{}).Error; err != nil {
					t.Errorf("cleanup task stages: %v", err)
				}
				if err := f.db.Where("id = ?", run.ID).Delete(&models.Run{}).Error; err != nil {
					t.Errorf("cleanup run: %v", err)
				}
			})
			for _, stage := range tc.stages {
				row := &models.TaskStage{ID: "ts-" + stage + "-" + run.ID[4:], RunID: run.ID, Stage: stage, Status: models.TaskStageStatusPending}
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := h.completeRunPhase(t.Context(), run, "plan", time.Now()); err != nil {
				t.Fatalf("completeRunPhase: %v", err)
			}
			if run.Status != tc.want {
				t.Fatalf("status %s, want %s", run.Status, tc.want)
			}
			if run.Status == models.RunStatusErrored && run.ErrorMessage != unreadEmptyApplyPlanDetail {
				t.Errorf("error message %q, want the unread plan detail", run.ErrorMessage)
			}
			if tc.wantAfterPostPlan == "" {
				return
			}
			// Persist what the completion decided and let the engine continue the run once its
			// post-plan stage passed, as the callback handler and the orchestrator sweep do.
			if err := f.db.Model(run).Select("status", "auto_apply_resolved").Updates(run).Error; err != nil {
				t.Fatal(err)
			}
			var stage models.TaskStage
			if err := f.db.First(&stage, "run_id = ? AND stage = ?", run.ID, models.TaskStagePostPlan).Error; err != nil {
				t.Fatal(err)
			}
			if err := engine.ContinueRun(&stage); err != nil {
				t.Fatalf("ContinueRun: %v", err)
			}
			var after models.Run
			if err := f.db.Select("status").First(&after, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if after.Status != tc.wantAfterPostPlan {
				t.Errorf("after the post-plan stage: %s, want %s", after.Status, tc.wantAfterPostPlan)
			}
		})
	}
}

// An automatic apply, an empty apply included, that waits for its pre-apply stage is dispatched
// only when that stage passes: a failed mandatory task holds it for an override, and an errored
// one fails the run.
func TestCompleteRunPhase_AutomaticApplyPassesItsPreApplyGate(t *testing.T) {
	f := setupOrgVersionFixture(t)
	if err := testschema.Ensure(f.db); err != nil {
		t.Fatal(err)
	}
	org := f.createOrg(t, "preapplygate-"+f.sfx)
	ws := f.workspaceIn(t, org, "preapplygate-ws", "")
	h := &RunnerAgentHandler{db: f.db}
	engine := runtask.NewEngine(repository.NewRunRepository(f.db), repository.NewTaskStageRepository(f.db))

	empty := models.PlanOutput{"format_version": "1.2", "AddCount": float64(0)}
	changes := models.PlanOutput{"format_version": "1.2", "AddCount": float64(1)}
	for _, run := range []struct {
		name            string
		autoApply       bool
		allowEmptyApply bool
		postPlan        bool
		plan            models.PlanOutput
	}{
		{name: "auto-apply", autoApply: true, plan: changes},
		{name: "auto-apply after post-plan", autoApply: true, postPlan: true, plan: changes},
		{name: "empty apply", allowEmptyApply: true, plan: empty},
	} {
		for _, outcome := range []struct {
			result    string
			wantRun   models.RunStatus
			wantStage string
		}{
			{models.TaskResultStatusPassed, models.RunStatusApplying, models.TaskStageStatusPassed},
			{models.TaskResultStatusFailed, models.RunStatusPreApplyRunning, models.TaskStageStatusAwaitingOverride},
			{models.TaskResultStatusErrored, models.RunStatusErrored, models.TaskStageStatusErrored},
		} {
			t.Run(run.name+" "+outcome.result, func(t *testing.T) {
				// The plan was dispatched, as every plan that completes was.
				planDispatched := time.Now().Add(-time.Minute)
				r := &models.Run{
					WorkspaceID: ws.ID, Status: models.RunStatusPlanning, Operation: models.RunOperationPlanAndApply,
					AutoApplyAfterPlan: true, AutoApply: run.autoApply, AllowEmptyApply: run.allowEmptyApply, PlanOutput: run.plan,
					DispatchedAt: &planDispatched,
				}
				if err := f.db.Create(r).Error; err != nil {
					t.Fatal(err)
				}
				stage := &models.TaskStage{ID: "ts-gate-" + r.ID[4:], RunID: r.ID, Stage: models.TaskStagePreApply, Status: models.TaskStageStatusPending}
				t.Cleanup(func() {
					if err := f.db.Where("task_stage_id = ?", stage.ID).Delete(&models.TaskResult{}).Error; err != nil {
						t.Errorf("cleanup task results: %v", err)
					}
					if err := f.db.Where("id = ?", stage.ID).Delete(&models.TaskStage{}).Error; err != nil {
						t.Errorf("cleanup task stage: %v", err)
					}
					if err := f.db.Where("id = ?", r.ID).Delete(&models.Run{}).Error; err != nil {
						t.Errorf("cleanup run: %v", err)
					}
				})
				if err := f.db.Create(stage).Error; err != nil {
					t.Fatal(err)
				}
				var postPlan *models.TaskStage
				if run.postPlan {
					postPlan = &models.TaskStage{RunID: r.ID, Stage: models.TaskStagePostPlan, Status: models.TaskStageStatusRunning}
					if err := f.db.Create(postPlan).Error; err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := f.db.Delete(postPlan).Error; err != nil {
							t.Errorf("cleanup post-plan stage: %v", err)
						}
					})
				}

				if err := h.completeRunPhase(t.Context(), r, "plan", time.Now()); err != nil {
					t.Fatalf("completeRunPhase: %v", err)
				}
				wantAfterPlan := models.RunStatusPreApplyRunning
				if postPlan != nil {
					wantAfterPlan = models.RunStatusPostPlanRunning
				}
				if r.Status != wantAfterPlan {
					t.Fatalf("status %s after the plan, want %s", r.Status, wantAfterPlan)
				}
				if err := f.db.Model(r).Select("status", "auto_apply_resolved").Updates(r).Error; err != nil {
					t.Fatal(err)
				}
				if postPlan != nil {
					if err := engine.FinalizeStage(postPlan); err != nil {
						t.Fatal(err)
					}
					if err := f.db.Select("status").Take(r, "id = ?", r.ID).Error; err != nil {
						t.Fatal(err)
					}
					if r.Status != models.RunStatusPreApplyRunning {
						t.Fatalf("status %s after post-plan, want pre_apply_running", r.Status)
					}
				}

				// The orchestrator starts the stage and the task answers.
				if err := f.db.Model(stage).Update("status", models.TaskStageStatusRunning).Error; err != nil {
					t.Fatal(err)
				}
				result := &models.TaskResult{
					TaskStageID: stage.ID, Status: outcome.result, TaskName: "gate", TaskURL: "https://gate.example.test",
					EnforcementLevel: models.TaskEnforcementMandatory,
				}
				if err := f.db.Create(result).Error; err != nil {
					t.Fatal(err)
				}
				loaded, err := repository.NewTaskStageRepository(f.db).GetByID(stage.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := engine.FinalizeStage(loaded); err != nil {
					t.Fatalf("FinalizeStage: %v", err)
				}

				var after models.Run
				if err := f.db.Select("status", "apply_started_at").First(&after, "id = ?", r.ID).Error; err != nil {
					t.Fatal(err)
				}
				if after.Status != outcome.wantRun {
					t.Errorf("run %s, want %s", after.Status, outcome.wantRun)
				}
				// Dispatched means a launcher can be offered the apply: the predicate of the offer
				// queries in core/repository/reservation.go, over offerableRunStatuses.
				var offerable int64
				if err := f.db.Model(&models.Run{}).
					Where("id = ? AND status IN ? AND runner_id IS NULL AND dispatched_at IS NULL", r.ID,
						[]models.RunStatus{models.RunStatusPending, models.RunStatusPrePlanCompleted, models.RunStatusApplying}).
					Count(&offerable).Error; err != nil {
					t.Fatal(err)
				}
				if want := outcome.wantRun == models.RunStatusApplying; (offerable == 1) != want {
					t.Errorf("the apply can be offered to a launcher: %v, want %v (it is dispatched only when the stage passed)", offerable == 1, want)
				}
				if started := after.ApplyStartedAt != nil; started != (outcome.wantRun == models.RunStatusApplying) {
					t.Errorf("apply started %v, want it only when the stage passed", started)
				}
				var gate models.TaskStage
				if err := f.db.Select("status").First(&gate, "id = ?", stage.ID).Error; err != nil {
					t.Fatal(err)
				}
				if gate.Status != outcome.wantStage {
					t.Errorf("stage %s, want %s", gate.Status, outcome.wantStage)
				}
			})
		}
	}
}
