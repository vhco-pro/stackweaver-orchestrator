// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func setupOutcomeCallback(t *testing.T) (func(string, int) string, *repository.TaskResultRepository, string) {
	t.Helper()
	f := setupRunAuthzFixture(t)
	stage := seedStage(t, f, f.runID, models.TaskStagePrePlan)
	result := &models.TaskResult{TaskStageID: stage.ID, TaskName: "Policy check", Status: models.TaskResultStatusPending}
	if err := f.db.Create(result).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(result).Error; err != nil {
			t.Error(err)
		}
	})
	results := repository.NewTaskResultRepository(f.db)
	f.handler.taskResultRepo = results
	f.router.PATCH("/api/v2/task-results/:id/callback", f.handler.TaskResultCallback)

	SetTaskTokenSecret([]byte("task-outcomes-test-key"))
	t.Cleanup(func() { SetTaskTokenSecret(nil) })
	token := MintTaskPlanToken(TaskPlanTokenClaims{
		ResultID: result.ID, StageID: stage.ID, RunID: f.runID, WorkspaceID: f.workspaceID, Purpose: "callback",
	})
	path := "/api/v2/task-results/" + result.ID + "/callback"
	callback := func(body string, want int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("callback = %d, want %d (%s)", rec.Code, want, rec.Body.String())
		}
		return rec.Body.String()
	}
	return callback, results, result.ID
}

func TestTaskResultCallback_StoresRelationshipOutcomes(t *testing.T) {
	callback, results, resultID := setupOutcomeCallback(t)
	wantOutcome := func(id string) {
		t.Helper()
		outcomes, err := results.ListOutcomes(resultID)
		if err != nil {
			t.Fatal(err)
		}
		if id == "" {
			if len(outcomes) != 0 {
				t.Errorf("outcomes after clearing = %d, want none", len(outcomes))
			}
			return
		}
		if len(outcomes) != 1 || outcomes[0].OutcomeID != id || outcomes[0].Description != "Policy finding" {
			t.Errorf("stored outcomes = %+v, want one finding with ID %q", outcomes, id)
		}
	}

	callback(`{"data":{"type":"task-results","attributes":{"status":"running"},"relationships":{"outcomes":{"data":[{"type":"task-result-outcomes","attributes":{"outcome-id":"first","description":"Policy finding"}}]}}}}`, http.StatusOK)
	wantOutcome("first")
	callback(`{"data":{"type":"task-results","attributes":{"status":"running"}}}`, http.StatusOK)
	wantOutcome("first")
	body := callback(`{"data":{"type":"task-results","attributes":{"status":"running"},"relationships":{"outcomes":{"data":null}}}}`, http.StatusBadRequest)
	if !strings.Contains(body, "data.relationships.outcomes.data") {
		t.Errorf("null outcome list response does not name the member: %s", body)
	}
	wantOutcome("first")
	callback(`{"data":{"type":"task-results","attributes":{"status":"running"},"relationships":{"outcomes":{"data":[{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding"}}]}}}}`, http.StatusOK)
	wantOutcome("replacement")
	callback(`{"data":{"type":"task-results","attributes":{"status":"running"},"relationships":{"outcomes":{"data":[]}}}}`, http.StatusOK)
	wantOutcome("")
	callback(`{"data":{"type":"task-results","attributes":{"status":"running"}},"included":[{"type":"task-result-outcomes","attributes":{"outcome-id":"legacy","description":"Policy finding"}}]}`, http.StatusOK)
	wantOutcome("legacy")
}

func TestTaskResultCallback_RejectsInvalidOutcomesBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, detail string
	}{
		{"wrong type", `{"type":"task-result-outcome","attributes":{"outcome-id":"replacement"}}`, "type must be task-result-outcomes"},
		{"missing attributes", `{"type":"task-result-outcomes"}`, "outcome-id must be nonempty"},
		{"empty attributes", `{"type":"task-result-outcomes","attributes":{}}`, "outcome-id must be nonempty"},
		{"empty outcome ID", `{"type":"task-result-outcomes","attributes":{"outcome-id":"","description":"Policy finding"}}`, "outcome-id must be nonempty"},
		{"empty description", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":""}}`, "description must be nonempty"},
		{"blank outcome ID", `{"type":"task-result-outcomes","attributes":{"outcome-id":"   ","description":"Policy finding"}}`, "outcome-id must be nonempty"},
		{"blank description", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"   "}}`, "description must be nonempty"},
		{"outcome ID longer than its column", `{"type":"task-result-outcomes","attributes":{"outcome-id":"` + strings.Repeat("é", 256) + `","description":"Policy finding"}}`, "outcome-id must be at most 255 characters"},
		{"scalar group", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":"Denied"}}}`, "outcome tags must be an object of label arrays"},
		{"null group", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":null}}}`, "outcome tags must be an object of label arrays"},
		{"scalar label", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":["Denied"]}}}`, "outcome tags must be an object of label arrays"},
		{"null label", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":[null]}}}`, "outcome tags must be an object of label arrays"},
		{"NUL in the outcome ID", `{"type":"task-result-outcomes","attributes":{"outcome-id":"a\u0000b","description":"Policy finding"}}`, "must not contain a NUL character"},
		{"NUL in the description", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"a\u0000b"}}`, "must not contain a NUL character"},
		{"NUL in the body", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","body":"a\u0000b"}}`, "must not contain a NUL character"},
		{"NUL in the URL", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","url":"https://example.com/\u0000"}}`, "must not contain a NUL character"},
		{"NUL in a tag group", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"a\u0000b":[]}}}`, "must not contain a NUL character"},
		{"NUL in a tag label", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":[{"label":"a\u0000b"}]}}}`, "must not contain a NUL character"},
		{"NUL in an unread tag member", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":[{"label":"Denied","more":["a\u0000b"]}]}}}`, "must not contain a NUL character"},
		{"missing label", `{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding","tags":{"Status":[{"level":"error"}]}}}`, "outcome tags must be an object of label arrays"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			callback, results, resultID := setupOutcomeCallback(t)
			callback(`{"data":{"type":"task-results","attributes":{"status":"running","message":"Earlier message","url":"https://example.com/earlier"},"relationships":{"outcomes":{"data":[{"type":"task-result-outcomes","attributes":{"outcome-id":"earlier","description":"Earlier finding","tags":{"Status":[{"label":"Review","level":"info"}],"Severity":[]}}}]}}}}`, http.StatusOK)
			before, err := results.GetByID(resultID)
			if err != nil {
				t.Fatal(err)
			}
			body := callback(`{"data":{"type":"task-results","attributes":{"status":"passed","message":"New message","url":"https://example.com/new"},"relationships":{"outcomes":{"data":[`+tc.outcome+`]}}}}`, http.StatusUnprocessableEntity)
			if !strings.Contains(body, tc.detail) {
				t.Errorf("callback error = %s, want %q", body, tc.detail)
			}
			result, err := results.GetByID(resultID)
			if err != nil {
				t.Fatal(err)
			}
			if result.Status != models.TaskResultStatusRunning || result.Message != "Earlier message" || result.URL != "https://example.com/earlier" ||
				!result.UpdatedAt.Equal(before.UpdatedAt) {
				t.Errorf("stored result = %+v, want it unchanged", result)
			}
			outcomes, err := results.ListOutcomes(resultID)
			if err != nil {
				t.Fatal(err)
			}
			if len(outcomes) != 1 || outcomes[0].OutcomeID != "earlier" || outcomes[0].Description != "Earlier finding" {
				t.Errorf("stored outcomes = %+v, want the earlier finding", outcomes)
			}
			callback(`{"data":{"type":"task-results","attributes":{"status":"passed"},"relationships":{"outcomes":{"data":[{"type":"task-result-outcomes","attributes":{"outcome-id":"replacement","description":"Policy finding"}}]}}}}`, http.StatusOK)
		})
	}
}

func TestTaskResultCallback_RefusesNULInTheVerdict(t *testing.T) {
	callback, results, resultID := setupOutcomeCallback(t)
	for _, attribute := range []string{"message", "url"} {
		body := callback(`{"data":{"type":"task-results","attributes":{"status":"passed","`+attribute+`":"a\u0000b"}}}`, http.StatusUnprocessableEntity)
		if !strings.Contains(body, attribute+" must not contain a NUL character") {
			t.Errorf("%s: %s", attribute, body)
		}
	}
	if result, err := results.GetByID(resultID); err != nil || result.Status != models.TaskResultStatusPending {
		t.Errorf("stored result = %+v (%v), want it pending", result, err)
	}
}
