// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func stageRead(f *runAuthzFixture, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func seedStage(t *testing.T, f *runAuthzFixture, runID, boundary string) *models.TaskStage {
	t.Helper()
	stage := &models.TaskStage{RunID: runID, Stage: boundary, Status: models.TaskStageStatusRunning}
	if err := f.db.Create(stage).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(stage).Error; err != nil {
			t.Error(err)
		}
	})
	return stage
}

func seedStageTestRun(t *testing.T, f *runAuthzFixture, operation models.RunOperation) *models.Run {
	t.Helper()
	run := &models.Run{WorkspaceID: f.workspaceID, Operation: operation, Status: models.RunStatusPending}
	if err := f.db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(run).Error; err != nil {
			t.Error(err)
		}
	})
	return run
}

func assertRunStageRelationship(t *testing.T, raw json.RawMessage, run *tfe.Run, want []jsonapi.ResourceID) {
	t.Helper()
	var resource struct {
		Relationships map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &resource); err != nil {
		t.Fatal(err)
	}
	var relationship jsonapi.ManyRelationship
	if member := resource.Relationships["task-stages"]; member == nil {
		t.Fatalf("run %s has no task-stages relationship", run.ID)
	} else if err := json.Unmarshal(member, &relationship); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(relationship.Data, want) {
		t.Errorf("run %s task-stages data = %#v, want %#v", run.ID, relationship.Data, want)
	}
	if len(run.TaskStages) != len(want) {
		t.Fatalf("go-tfe decoded %d stages for run %s, want %d", len(run.TaskStages), run.ID, len(want))
	}
	for i, stage := range run.TaskStages {
		if stage.ID != want[i].ID {
			t.Errorf("go-tfe stage %d = %s, want %s", i, stage.ID, want[i].ID)
		}
	}
}

func TestRunTaskStageRelationships(t *testing.T) {
	f := setupRunAuthzFixture(t)
	full := seedStageTestRun(t, f, models.RunOperationPlanAndApply)
	plan := seedStageTestRun(t, f, models.RunOperationPlanOnly)
	empty := seedStageTestRun(t, f, models.RunOperationPlanAndApply)
	want := map[string][]jsonapi.ResourceID{empty.ID: {}}
	for _, run := range []*models.Run{full, plan} {
		stages := []string{models.TaskStagePostPlan, models.TaskStagePrePlan}
		if run == full {
			stages = append([]string{models.TaskStagePreApply}, stages...)
		}
		for _, boundary := range stages {
			stage := seedStage(t, f, run.ID, boundary)
			want[run.ID] = append([]jsonapi.ResourceID{{ID: stage.ID, Type: "task-stages"}}, want[run.ID]...)
		}
	}
	for _, run := range []*models.Run{full, plan, empty} {
		t.Run("read/"+string(run.Operation)+"/"+run.ID, func(t *testing.T) {
			rec := stageRead(f, "/runs/"+run.ID)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET run = %d: %s", rec.Code, rec.Body)
			}
			var doc struct{ Data json.RawMessage }
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var decoded tfe.Run
			if err := tfejsonapi.UnmarshalPayload(bytes.NewReader(rec.Body.Bytes()), &decoded); err != nil {
				t.Fatal(err)
			}
			assertRunStageRelationship(t, doc.Data, &decoded, want[run.ID])
		})
	}
	for _, tc := range []struct {
		name, path string
		ids        []string
	}{
		{"workspace list", "/workspaces/" + f.workspaceID + "/runs?filter[operation]=plan_only", []string{plan.ID}},
		{"organization list", "/organizations/" + f.orgName + "/runs", []string{full.ID, plan.ID, empty.ID}},
		{"queue", "/organizations/" + f.orgName + "/runs/queue", []string{full.ID, plan.ID, empty.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := stageRead(f, tc.path)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET list = %d: %s", rec.Code, rec.Body)
			}
			var doc struct{ Data []json.RawMessage }
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			runs, err := tfejsonapi.UnmarshalManyPayload(bytes.NewReader(rec.Body.Bytes()), reflect.TypeFor[*tfe.Run]())
			if err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool)
			for i, value := range runs {
				run := value.(*tfe.Run)
				if stages, ok := want[run.ID]; ok {
					assertRunStageRelationship(t, doc.Data[i], run, stages)
					seen[run.ID] = true
				}
			}
			for _, id := range tc.ids {
				if !seen[id] {
					t.Errorf("run %s missing from list", id)
				}
			}
		})
	}
}

func TestWorkspaceIncludedRunOmitsTaskStages(t *testing.T) {
	resource := formatRunForInclusion(&repository.LatestRunSummary{ID: "run-test"})
	data, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Relationships map[string]json.RawMessage
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if _, found := wire.Relationships["task-stages"]; found {
		t.Fatal("workspace's included run exposes task stages")
	}
}
