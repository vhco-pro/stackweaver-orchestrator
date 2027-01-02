// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The workspace run list follows TFE's `GET /workspaces/:id/runs` (#1077): "By default, plan_only
// runs will be excluded from the results. To see all runs, use filter[operation] with all
// available operations included as a comma-separated list." It reads filter[operation],
// filter[status], filter[source], filter[status_group] and the search[...] parameters, and
// reports the total of the filtered list.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestRunListFilters

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func TestRunListFilters(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	cv := f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
	if err := f.db.Model(cv).Updates(map[string]any{"commit_hash": "feedbeef01", "committer": "octo-dev"}).Error; err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	type spec struct {
		op         models.RunOperation
		status     models.RunStatus
		withCV     bool
		source     string
		emptyApply bool
		savePlan   bool
		minute     int
	}
	seed := func(s spec) string {
		t.Helper()
		r := &models.Run{
			WorkspaceID: f.workspace, Operation: s.op, Status: s.status, Source: s.source,
			AllowEmptyApply: s.emptyApply, SavePlan: s.savePlan, CreatedAt: base.Add(time.Duration(s.minute) * time.Minute),
		}
		if s.withCV {
			r.ConfigurationVersionID = &cv.ID
		}
		if err := f.db.Create(r).Error; err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	// planOnly and destroy are stored without a source, as runs before the column were.
	planOnly := seed(spec{op: models.RunOperationPlanOnly, status: models.RunStatusPlannedAndFinished, withCV: true, minute: 0})
	applied := seed(spec{op: models.RunOperationPlanAndApply, status: models.RunStatusApplied, withCV: true, source: models.RunSourceConfigurationVersion, minute: 1})
	planned := seed(spec{op: models.RunOperationPlanAndApply, status: models.RunStatusPlanned, source: models.RunSourceUI, minute: 2})
	destroy := seed(spec{op: models.RunOperationDestroy, status: models.RunStatusErrored, minute: 3})
	emptyApply := seed(spec{op: models.RunOperationPlanAndApply, status: models.RunStatusApplied, withCV: true, source: models.RunSourceAPI, emptyApply: true, minute: 4})
	pending := seed(spec{op: models.RunOperationPlanAndApply, status: models.RunStatusPending, source: models.RunSourceAPI, minute: 5})
	saved := seed(spec{op: models.RunOperationPlanAndApply, status: models.RunStatusPlannedAndSaved, source: models.RunSourceUI, savePlan: true, minute: 6})

	list := func(t *testing.T, query url.Values) ([]string, int) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+f.workspace+"/runs?"+query.Encode(), nil)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET runs?%s: %d %s", query.Encode(), rec.Code, rec.Body.String())
		}
		var doc struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Meta struct {
				Pagination *struct {
					TotalCount int `json:"total-count"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Meta.Pagination == nil {
			t.Fatalf("GET runs?%s: no pagination metadata", query.Encode())
		}
		ids := make([]string, len(doc.Data))
		for i, d := range doc.Data {
			ids[i] = d.ID
		}
		return ids, doc.Meta.Pagination.TotalCount
	}

	cases := []struct {
		name  string
		query url.Values
		want  []string
	}{
		{"plan-only runs are left out by default", url.Values{}, []string{saved, pending, emptyApply, destroy, planned, applied}},
		{"every operation lists every run", url.Values{"filter[operation]": {"plan_only,plan_and_apply,destroy,empty_apply,save_plan"}}, []string{saved, pending, emptyApply, destroy, planned, applied, planOnly}},
		{"the operation names the API reports are accepted", url.Values{"filter[operation]": {"plan-only"}}, []string{planOnly}},
		{"empty_apply lists the runs created with allow-empty-apply", url.Values{"filter[operation]": {"empty_apply"}}, []string{emptyApply}},
		{"plan_and_apply lists ordinary runs", url.Values{"filter[operation]": {"plan_and_apply"}}, []string{pending, planned, applied}},
		{"save_plan lists saved plans", url.Values{"filter[operation]": {"save_plan"}}, []string{saved}},
		{"an operation Stackweaver never runs matches nothing", url.Values{"filter[operation]": {"refresh_only"}}, nil},
		{"status", url.Values{"filter[status]": {"applied,errored"}}, []string{emptyApply, destroy, applied}},
		{"status group final", url.Values{"filter[status_group]": {"final"}}, []string{emptyApply, destroy, applied}},
		{"status group non_final", url.Values{"filter[status_group]": {"non_final"}}, []string{saved, pending, planned}},
		{"status group discardable leaves a pending run out", url.Values{"filter[status_group]": {"discardable"}}, []string{saved, planned}},
		{"source tfe-configuration-version", url.Values{"filter[source]": {"tfe-configuration-version"}, "filter[operation]": {"plan_only,plan_and_apply"}}, []string{applied, planOnly}},
		{"source tfe-api, stored or derived", url.Values{"filter[source]": {"tfe-api"}}, []string{pending, emptyApply, destroy}},
		{"source tfe-ui, whoever reads it", url.Values{"filter[source]": {"tfe-ui"}}, []string{saved, planned}},
		{"search commit", url.Values{"search[commit]": {"feedbeef"}, "filter[operation]": {"plan_only,plan_and_apply"}}, []string{applied, planOnly}},
		{"search user", url.Values{"search[user]": {"octo"}}, []string{emptyApply, applied}},
		{"search basic by run id", url.Values{"search[basic]": {destroy}}, []string{destroy}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, total := list(t, tc.query)
			if !slices.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
				t.Errorf("runs %v, want %v", got, tc.want)
			}
			if total != len(tc.want) {
				t.Errorf("total-count %d, want %d", total, len(tc.want))
			}
		})
	}

	t.Run("the meta names the optional create attributes this API honours", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+f.workspace+"/runs", nil)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		var doc struct {
			Meta struct {
				RunCreateAttributes []string `json:"run-create-attributes"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(doc.Meta.RunCreateAttributes, "allow-empty-apply") {
			t.Errorf("run-create-attributes %v, want allow-empty-apply among them", doc.Meta.RunCreateAttributes)
		}
	})

	t.Run("an unknown status group is refused", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/workspaces/"+f.workspace+"/runs?filter%5Bstatus_group%5D=soon", nil)
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%d %s, want 400", rec.Code, rec.Body.String())
		}
	})
}

// A run takes its source when it is queued: a browser session's run is tfe-ui to every reader, a
// token's is tfe-api, with or without a configuration version.
func TestRunCreateStoresTheSource(t *testing.T) {
	f := setupRunCreateConfigurationVersions(t)
	f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
	for method, want := range map[string]string{"session": models.RunSourceUI, "api_key": models.RunSourceAPI} {
		t.Run(method, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"data": map[string]any{
				"type": "runs", "attributes": map[string]any{"plan-only": true},
				"relationships": map[string]any{"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.workspace}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runs", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/vnd.api+json")
			req.Header.Set("X-Test-Auth-Method", method)
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("POST /runs: %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					ID         string `json:"id"`
					Attributes struct {
						Source string `json:"source"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			var stored models.Run
			if err := f.db.Select("source").First(&stored, "id = ?", doc.Data.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.Source != want || doc.Data.Attributes.Source != want {
				t.Errorf("stored source %q, reported %q, want %q", stored.Source, doc.Data.Attributes.Source, want)
			}
		})
	}
}
