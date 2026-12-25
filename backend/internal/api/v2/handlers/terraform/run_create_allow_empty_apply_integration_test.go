// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Run create stores TFE's `allow-empty-apply` and the run resource reports it (#1076). The
// transition it causes, a no-change plan that applies, is pinned in the handlers package
// (TestCompleteRunPhase_AllowEmptyApply).
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestRunCreateAllowEmptyApply

//go:build integration

package terraform

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestRunCreateAllowEmptyApply(t *testing.T) {
	for name, tc := range map[string]struct {
		attributes map[string]any
		want       bool
	}{
		"sent true":  {map[string]any{"allow-empty-apply": true}, true},
		"sent false": {map[string]any{"allow-empty-apply": false}, false},
		"not sent":   {map[string]any{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupRunCreateConfigurationVersions(t)
			f.seedConfigurationVersion(t, models.ConfigurationVersionStatusUploaded, false, 0)
			rec := f.postRunDocument(t, tc.attributes, "")
			if rec.Code != http.StatusCreated {
				t.Fatalf("run create: %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					ID         string `json:"id"`
					Attributes struct {
						AllowEmptyApply bool `json:"allow-empty-apply"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Data.Attributes.AllowEmptyApply != tc.want {
				t.Errorf("reported allow-empty-apply %v, want %v", doc.Data.Attributes.AllowEmptyApply, tc.want)
			}
			run, err := f.runRepo.GetByID(doc.Data.ID)
			if err != nil {
				t.Fatal(err)
			}
			if run.AllowEmptyApply != tc.want {
				t.Errorf("stored allow-empty-apply %v, want %v", run.AllowEmptyApply, tc.want)
			}
		})
	}
}
