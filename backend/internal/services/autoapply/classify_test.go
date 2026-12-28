// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package autoapply

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name          string
		fixture       string
		document      string
		counts        Counts
		allowsUpdates bool
		allowsCreates bool
	}{
		{name: "no-op", fixture: "no-op.json", allowsUpdates: true, allowsCreates: true},
		{name: "create", fixture: "create.json", counts: Counts{Create: 1}, allowsUpdates: true, allowsCreates: true},
		{name: "update", fixture: "update.json", counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "replace delete first", fixture: "replace-delete-first.json", counts: Counts{Replace: 1}},
		{name: "replace create first", fixture: "replace-create-first.json", counts: Counts{Replace: 1}},
		{name: "destroy", fixture: "destroy.json", counts: Counts{Delete: 1}},
		{name: "import", fixture: "import.json", counts: Counts{Create: 1}, allowsUpdates: true, allowsCreates: true},
		{name: "moved", fixture: "moved.json", counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "output create", fixture: "output-create.json", counts: Counts{Create: 1}, allowsUpdates: true, allowsCreates: true},
		{name: "output update", fixture: "output-update.json", counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "output delete", document: `{"output_changes":{"example":{"actions":["delete"]}}}`, counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "forget", fixture: "forget.json", counts: Counts{Unknown: 1}},
		{name: "refresh with output changes", fixture: "refresh-output-update.json", counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "refresh without changes", fixture: "refresh-no-op.json", allowsUpdates: true, allowsCreates: true},
		{name: "refresh with resource drift", document: `{"stackweaver_refresh_only":true,"resource_drift":[{"change":{"actions":["delete"]}}]}`, counts: Counts{Update: 1}, allowsUpdates: true},
		{name: "ignore drift during ordinary plan", document: `{"resource_drift":[{"change":{"actions":["delete"]}}]}`, allowsUpdates: true, allowsCreates: true},
		{name: "read", document: `{"resource_changes":[{"change":{"actions":["read"]}}]}`, allowsUpdates: true, allowsCreates: true},
		{name: "unknown action", document: `{"resource_changes":[{"change":{"actions":["future-action"]}}]}`, counts: Counts{Unknown: 1}},
		{name: "unknown output action", document: `{"output_changes":{"example":{"actions":["read"]}}}`, counts: Counts{Unknown: 1}},
		{name: "unreadable actions", document: `{"resource_changes":[{"change":{"actions":[]}}]}`, counts: Counts{Unknown: 1}},
		{name: "unreadable output actions", document: `{"output_changes":{"example":{"actions":"create"}}}`, counts: Counts{Unknown: 1}},
		{name: "counts without change lists", document: `{"AddCount":1}`, counts: Counts{Unknown: 1}},
		{name: "destroy count with only an output create", document: `{"DestroyCount":1,"output_changes":{"example":{"actions":["create"]}}}`, counts: Counts{Create: 1, Unknown: 1}},
		{name: "mixed classes", document: `{"resource_changes":[{"change":{"actions":["create"]}},{"change":{"actions":["create"]}},{"change":{"actions":["delete"]}}],"output_changes":{"example":{"actions":["update"]}}}`, counts: Counts{Create: 2, Update: 1, Delete: 1}},
		{name: "missing document", counts: Counts{Unknown: 1}},
		{name: "non-object document", document: `[]`, counts: Counts{Unknown: 1}},
		{name: "malformed document", document: `{"resource_changes":`, counts: Counts{Unknown: 1}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw := []byte(test.document)
			if test.fixture != "" {
				var err error
				raw, err = os.ReadFile(filepath.Join("testdata", test.fixture))
				if err != nil {
					t.Fatal(err)
				}
			}
			var plan models.PlanOutput
			if len(raw) != 0 {
				err := json.Unmarshal(raw, &plan)
				if test.name == "non-object document" || test.name == "malformed document" {
					if err == nil {
						t.Fatal("expected the plan document to be unreadable")
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}

			got := Classify(plan)
			if got != test.counts {
				t.Errorf("Classify() = %+v, want %+v", got, test.counts)
			}
			for policy, want := range map[string]bool{
				"all-changes":         true,
				"creates-and-updates": test.allowsUpdates,
				"creates-only":        test.allowsCreates,
			} {
				if allowed := got.Allows(policy); allowed != want {
					t.Errorf("Allows(%q) = %t, want %t", policy, allowed, want)
				}
			}
		})
	}
}
