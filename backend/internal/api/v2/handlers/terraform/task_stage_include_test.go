// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"net/http"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

func TestTaskStageIncludeTaskResults(t *testing.T) {
	f := setupRunAuthzFixture(t)
	f.router.GET("/task-stages/:id", f.handler.GetTaskStage)
	post := seedStage(t, f, f.runID, models.TaskStagePostPlan)
	result := &models.TaskResult{
		TaskStageID: post.ID, TaskName: "check-plan", TaskURL: "https://example.test/task",
		Status: models.TaskResultStatusPassed, EnforcementLevel: "mandatory",
	}
	if err := f.db.Create(result).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(result).Error; err != nil {
			t.Error(err)
		}
	})
	for _, include := range []string{"task_results", "task-results", "task_results,policy_evaluations", "policy_evaluations,task-results"} {
		t.Run(include, func(t *testing.T) {
			rec := stageRead(f, "/task-stages/"+post.ID+"?include="+include)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET task stage = %d: %s", rec.Code, rec.Body)
			}
			var stage tfe.TaskStage
			if err := tfejsonapi.UnmarshalPayload(bytes.NewReader(rec.Body.Bytes()), &stage); err != nil {
				t.Fatal(err)
			}
			if len(stage.TaskResults) != 1 {
				t.Fatalf("go-tfe decoded %d results, want 1", len(stage.TaskResults))
			}
			got := stage.TaskResults[0]
			if got.ID != result.ID || got.TaskName != result.TaskName || string(got.Status) != result.Status {
				t.Errorf("go-tfe decoded task result as %q %q %q, want %q %q %q", got.ID, got.TaskName, got.Status, result.ID, result.TaskName, result.Status)
			}
		})
	}
}
