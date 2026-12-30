// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

func TestTaskStageListPagesThroughRun(t *testing.T) {
	f := setupRunAuthzFixture(t)
	f.router.GET("/runs/:id/task-stages", f.handler.ListTaskStages)
	post := seedStage(t, f, f.runID, models.TaskStagePostPlan)
	pre := seedStage(t, f, f.runID, models.TaskStagePrePlan)
	server := httptest.NewServer(f.router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{
		Address:  server.URL,
		BasePath: "/",
		Token:    "fixture-token",
		Headers:  http.Header{"X-Test-User": {f.owner.ID.String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	options := &tfe.TaskStageListOptions{ListOptions: tfe.ListOptions{PageNumber: 1, PageSize: 1}}
	for _, want := range []struct {
		page, next int
		id         string
	}{
		{page: 1, next: 2, id: pre.ID},
		{page: 2, next: 0, id: post.ID},
	} {
		list, err := client.TaskStages.List(t.Context(), f.runID, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 || list.Items[0].ID != want.id {
			t.Fatalf("page %d: got %d stages, want only %s", want.page, len(list.Items), want.id)
		}
		if list.Pagination == nil || list.CurrentPage != want.page || list.TotalCount != 2 || list.TotalPages != 2 || list.NextPage != want.next {
			t.Fatalf("page %d: pagination = %+v, want total 2, two pages and next page %d", want.page, list.Pagination, want.next)
		}
		options.PageNumber = list.NextPage
	}
	options.PageNumber = 3
	list, err := client.TaskStages.List(t.Context(), f.runID, options)
	if err != nil {
		t.Fatal(err)
	}
	if list.Pagination == nil || len(list.Items) != 0 || list.TotalCount != 2 {
		t.Fatalf("page 3: got %d stages and pagination %+v, want no stages and total 2", len(list.Items), list.Pagination)
	}
}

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
