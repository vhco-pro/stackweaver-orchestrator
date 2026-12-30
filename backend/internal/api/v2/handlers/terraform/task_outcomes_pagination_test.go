// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestTaskResultOutcomeListPages(t *testing.T) {
	f := setupRunAuthzFixture(t)
	results := repository.NewTaskResultRepository(f.db)
	f.handler.taskResultRepo = results
	f.router.GET("/task-results/:id/outcomes", f.handler.ListTaskResultOutcomes)
	stage := seedStage(t, f, f.runID, models.TaskStagePostPlan)
	result := &models.TaskResult{TaskStageID: stage.ID, TaskName: "check-plan"}
	if err := f.db.Create(result).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(result).Error; err != nil {
			t.Error(err)
		}
	})
	now := time.Now()
	first := &models.TaskResultOutcome{OutcomeID: "first", CreatedAt: now.Add(-time.Minute)}
	second := &models.TaskResultOutcome{OutcomeID: "second", CreatedAt: now}
	if err := results.ReplaceOutcomes(result.ID, []*models.TaskResultOutcome{first, second}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, outcome := range []*models.TaskResultOutcome{first, second} {
			if err := f.db.Delete(outcome).Error; err != nil {
				t.Error(err)
			}
		}
	})

	for _, want := range []struct {
		page int
		id   string
	}{
		{page: 1, id: first.ID},
		{page: 2, id: second.ID},
		{page: 3},
	} {
		rec := stageRead(f, fmt.Sprintf("/task-results/%s/outcomes?page[size]=1&page[number]=%d", result.ID, want.page))
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d: status %d: %s", want.page, rec.Code, rec.Body)
		}
		var doc struct {
			Data []jsonapi.ResourceID
			Meta jsonapi.PaginationMeta
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if want.id != "" {
			if len(doc.Data) != 1 || doc.Data[0].ID != want.id {
				t.Errorf("page %d: got %d outcomes, want only %s", want.page, len(doc.Data), want.id)
			}
		} else if len(doc.Data) != 0 {
			t.Errorf("page %d: got %d outcomes, want an empty page", want.page, len(doc.Data))
		}
		p := doc.Meta.Pagination
		if p.CurrentPage != want.page || p.PageSize != 1 || p.TotalCount == nil || *p.TotalCount != 2 ||
			p.TotalPages == nil || *p.TotalPages != 2 {
			t.Errorf("page %d: want page size 1, total count 2 and total pages 2: %s", want.page, rec.Body)
		}
		if want.page == 1 && (p.NextPage == nil || *p.NextPage != 2) || want.page > 1 && p.NextPage != nil {
			t.Errorf("page %d: want next page 2 on page 1 and null after it: %s", want.page, rec.Body)
		}
	}
}
