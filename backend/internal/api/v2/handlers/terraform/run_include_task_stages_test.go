// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestRunIncludeTaskStages(t *testing.T) {
	f := setupRunAuthzFixture(t)
	t.Run("no stages", func(t *testing.T) {
		rec := stageRead(f, "/runs/"+f.runID+"?include=task_stages")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET run = %d: %s", rec.Code, rec.Body)
		}
		var doc struct {
			Included json.RawMessage
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if string(doc.Included) != "[]" {
			t.Errorf("included = %q, want []", doc.Included)
		}
	})
	post := seedStage(t, f, f.runID, models.TaskStagePostPlan)
	pre := seedStage(t, f, f.runID, models.TaskStagePrePlan)
	for _, include := range []string{"task_stages", "task_stages,nonsense", "nonsense"} {
		t.Run(include, func(t *testing.T) {
			rec := stageRead(f, "/runs/"+f.runID+"?include="+include)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET run = %d: %s", rec.Code, rec.Body)
			}
			var doc struct {
				Data     json.RawMessage
				Included []jsonapi.ResourceID
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if include == "nonsense" {
				if doc.Included != nil || bytes.Contains(rec.Body.Bytes(), []byte(`"included"`)) {
					t.Fatalf("unknown include returned an included member: %s", rec.Body)
				}
				return
			}
			want := []jsonapi.ResourceID{{ID: pre.ID, Type: "task-stages"}, {ID: post.ID, Type: "task-stages"}}
			if len(doc.Included) != len(want) || doc.Included[0] != want[0] || doc.Included[1] != want[1] {
				t.Fatalf("included stages = %v, want %v", doc.Included, want)
			}
			var run tfe.Run
			if err := tfejsonapi.UnmarshalPayload(bytes.NewReader(rec.Body.Bytes()), &run); err != nil {
				t.Fatal(err)
			}
			assertRunStageRelationship(t, doc.Data, &run, want)
			for i, stage := range run.TaskStages {
				if stage.Status != tfe.TaskStageRunning || string(stage.Stage) != []string{pre.Stage, post.Stage}[i] {
					t.Errorf("go-tfe decoded stage %s as %s %s", stage.ID, stage.Stage, stage.Status)
				}
			}
		})
	}
}

func TestRunTaskStageQueryError(t *testing.T) {
	f := setupRunAuthzFixture(t)
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	f.handler.taskStageRepo = repository.NewTaskStageRepository(db)
	for _, path := range []string{
		"/runs/" + f.runID,
		"/runs/" + f.runID + "?include=task_stages",
		"/workspaces/" + f.workspaceID + "/runs",
		"/organizations/" + f.orgName + "/runs",
	} {
		t.Run(path, func(t *testing.T) {
			rec := stageRead(f, path)
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "Invalid include parameter") {
				t.Errorf("GET returned %d %s, want a server error", rec.Code, rec.Body)
			}
		})
	}
}
