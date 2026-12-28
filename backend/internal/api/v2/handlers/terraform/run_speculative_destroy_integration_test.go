// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A destroy run on a speculative configuration version is a speculative plan (#1227): TFE's
// speculative configuration version "may only be used to create runs which are speculative". It
// keeps its destroy operation only so its plan is a destroy plan (`terraform plan -destroy`), so
// every reader treats it as the plan-only run it is: it cannot be confirmed, it reports plan-only
// and is-confirmable false, and the run list counts it as a plan_only run, not a destroy.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestSpeculativeDestroyRun

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func TestSpeculativeDestroyRun(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	speculative := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, true, 0)
	uploaded := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 1)

	seed := func(t *testing.T, cv *models.ConfigurationVersion) string {
		t.Helper()
		r := &models.Run{
			WorkspaceID: f.workspace, Operation: models.RunOperationDestroy, Status: models.RunStatusPlanned,
			ConfigurationVersionID: &cv.ID, AutoApplyAfterPlan: true, Source: models.RunSourceAPI,
		}
		if err := f.db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	do := func(t *testing.T, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	status := func(t *testing.T, id string) models.RunStatus {
		t.Helper()
		var run models.Run
		if err := f.db.Select("status").First(&run, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return run.Status
	}

	previewRun := seed(t, speculative)
	destroyRun := seed(t, uploaded)

	t.Run("it reports plan-only and cannot be confirmed", func(t *testing.T) {
		rec := do(t, http.MethodGet, "/api/v2/runs/"+previewRun)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET run: %d %s", rec.Code, rec.Body.String())
		}
		var doc struct {
			Data struct {
				Attributes struct {
					PlanOnly  bool `json:"plan-only"`
					IsDestroy bool `json:"is-destroy"`
					Actions   struct {
						IsConfirmable bool `json:"is-confirmable"`
					} `json:"actions"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		a := doc.Data.Attributes
		if !a.PlanOnly || !a.IsDestroy || a.Actions.IsConfirmable {
			t.Errorf("plan-only %v, is-destroy %v, is-confirmable %v; want true, true, false", a.PlanOnly, a.IsDestroy, a.Actions.IsConfirmable)
		}
	})

	t.Run("its apply is unreachable, while the destroy's is pending", func(t *testing.T) {
		pending := seed(t, speculative)
		pendingDestroy := seed(t, uploaded)
		t.Cleanup(func() {
			if err := f.db.Where("id IN ?", []string{pending, pendingDestroy}).Delete(&models.Run{}).Error; err != nil {
				t.Errorf("deleting the pending runs: %v", err)
			}
		})
		for _, id := range []string{pending, pendingDestroy} {
			if err := f.db.Model(&models.Run{}).Where("id = ?", id).Update("status", models.RunStatusPending).Error; err != nil {
				t.Fatal(err)
			}
		}
		for id, want := range map[string]string{pending: "unreachable", pendingDestroy: "pending"} {
			rec := do(t, http.MethodGet, "/api/v2/applies/"+id)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET apply: %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					Attributes struct {
						Status string `json:"status"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.Attributes.Status != want {
				t.Errorf("run %s: apply status %q, want %q", id, doc.Data.Attributes.Status, want)
			}
		}
	})

	t.Run("apply is refused and the run stays planned", func(t *testing.T) {
		rec := do(t, http.MethodPost, "/api/v2/runs/"+previewRun+"/actions/apply")
		if rec.Code != http.StatusConflict {
			t.Fatalf("apply: %d %s, want 409", rec.Code, rec.Body.String())
		}
		if got := status(t, previewRun); got != models.RunStatusPlanned {
			t.Errorf("status %s after a refused apply, want planned", got)
		}
	})

	t.Run("a destroy on an uploaded configuration version still applies", func(t *testing.T) {
		rec := do(t, http.MethodPost, "/api/v2/runs/"+destroyRun+"/actions/apply")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("apply: %d %s, want 202", rec.Code, rec.Body.String())
		}
		if got := status(t, destroyRun); got != models.RunStatusApplying {
			t.Errorf("status %s, want applying", got)
		}
	})

	t.Run("the workspace's latest-run summary reports it speculative", func(t *testing.T) {
		for _, id := range []string{previewRun, destroyRun} {
			// Make each run the workspace's latest in turn.
			if err := f.db.Model(&models.Run{}).Where("id = ?", id).Update("created_at", time.Now().Add(time.Minute)).Error; err != nil {
				t.Fatal(err)
			}
			latest, err := f.runRepo.GetLatestByWorkspaceIDs([]string{f.workspace})
			if err != nil {
				t.Fatal(err)
			}
			got := latest[f.workspace]
			if got == nil || got.ID != id {
				t.Fatalf("latest run %+v, want %s", got, id)
			}
			included := formatRunForInclusion(got).Attributes
			if want := id == previewRun; got.Speculative != want || included.PlanOnly != want {
				t.Errorf("run %s: speculative %v, included plan-only %v, want %v", id, got.Speculative, included.PlanOnly, want)
			}
		}
	})

	t.Run("the run list counts it as plan_only", func(t *testing.T) {
		list := func(t *testing.T, ops string) []string {
			t.Helper()
			path := "/api/v2/workspaces/" + f.workspace + "/runs"
			if ops != "" {
				path += "?filter%5Boperation%5D=" + ops
			}
			rec := do(t, http.MethodGet, path)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET runs: %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, d := range doc.Data {
				ids = append(ids, d.ID)
			}
			return ids
		}
		for _, tc := range []struct {
			ops  string
			want []string
		}{
			{"plan_only", []string{previewRun}},
			{"destroy", []string{destroyRun}},
			{"empty_apply", nil},
			{"", []string{destroyRun}},
		} {
			if got := list(t, tc.ops); !slices.Equal(got, tc.want) {
				t.Errorf("filter[operation]=%q: runs %v, want %v", tc.ops, got, tc.want)
			}
		}
	})

	// `plan -destroy` previews a destroy; it must not cancel a deployment waiting for approval,
	// as a destroy that can apply does.
	t.Run("creating one leaves a deployment waiting for approval alone", func(t *testing.T) {
		deployment := &models.Run{
			WorkspaceID: f.workspace, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned,
			ConfigurationVersionID: &uploaded.ID, AutoApplyAfterPlan: true, Source: models.RunSourceAPI,
		}
		if err := f.db.Create(deployment).Error; err != nil {
			t.Fatal(err)
		}
		rec := f.postRunDocument(t, map[string]any{"is-destroy": true}, speculative.ID)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s, want 201", rec.Code, rec.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("id IN ?", []string{deployment.ID, created.Data.ID}).Delete(&models.Run{}).Error; err != nil {
				t.Errorf("deleting the runs: %v", err)
			}
		})
		if got := status(t, deployment.ID); got != models.RunStatusPlanned {
			t.Errorf("the deployment is %s after a speculative destroy was queued, want planned", got)
		}
	})

	// The duplicate check that answers a CLI retry with the run it already created must not
	// answer a destroy preview with another destroy: a real destroy that is pending, or a preview
	// of other configuration. A retry sends the same configuration version and gets its run back.
	t.Run("a destroy preview is answered only by a retry of itself", func(t *testing.T) {
		laterPreview := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, true, 2)
		pendingDestroy := &models.Run{
			WorkspaceID: f.workspace, Operation: models.RunOperationDestroy, Status: models.RunStatusPending,
			ConfigurationVersionID: &uploaded.ID, AutoApplyAfterPlan: true, Source: models.RunSourceAPI,
		}
		if err := f.db.Create(pendingDestroy).Error; err != nil {
			t.Fatal(err)
		}
		ids := []string{pendingDestroy.ID}
		t.Cleanup(func() {
			if err := f.db.Where("id IN ?", ids).Delete(&models.Run{}).Error; err != nil {
				t.Errorf("deleting the runs: %v", err)
			}
		})
		create := func(t *testing.T, cv *models.ConfigurationVersion) string {
			t.Helper()
			rec := f.postRunDocument(t, map[string]any{"is-destroy": true, "refresh": true}, cv.ID)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create: %d %s, want 201", rec.Code, rec.Body.String())
			}
			var created struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(ids, created.Data.ID) {
				ids = append(ids, created.Data.ID)
			}
			return created.Data.ID
		}

		first := create(t, speculative)
		if first == pendingDestroy.ID {
			t.Fatalf("a destroy preview was answered with the pending destroy %s", pendingDestroy.ID)
		}
		if got := status(t, pendingDestroy.ID); got != models.RunStatusPending {
			t.Errorf("the pending destroy is %s after a preview was queued, want pending", got)
		}
		second := create(t, laterPreview)
		if second == first {
			t.Errorf("a preview of another configuration version was answered with the earlier preview %s", first)
		}
		if retry := create(t, laterPreview); retry != second {
			t.Errorf("a retry of the preview created run %s, want its run %s back", retry, second)
		}
	})
}
