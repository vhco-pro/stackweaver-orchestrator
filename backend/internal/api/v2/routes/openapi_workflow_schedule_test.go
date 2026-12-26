// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenAPIWorkflowScheduleContract holds the API reference to the nulls a workflow schedule's runs
// have: a refused launch has no last workflow job and Run now no due time. Run now's answer names the
// workflow run too.
func TestOpenAPIWorkflowScheduleContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "docs/api-reference/openapi.json")) //nolint:gosec // G304: the repository's own reference file
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	answer := func(method, path string, collection bool, keys ...string) map[string]any {
		t.Helper()
		at := []string{"paths", path, method, "responses", "200", "content", "application/json", "schema", "properties", "data"}
		if collection {
			at = append(at, "items")
		}
		return openAPINode(t, doc, append(append(at, "properties"), keys...)...)
	}
	lastRun := []string{"relationships", "properties", "last-workflow-job", "properties", "data"}
	dueTime := []string{"attributes", "properties", "scheduled-for"}
	for name, node := range map[string]map[string]any{
		"a schedule's last workflow job":   answer("get", "/api/v2/ansible/schedules/{schedule_id}", false, lastRun...),
		"a listed schedule's last run":     answer("get", "/api/v2/organizations/{name}/ansible/schedules", true, lastRun...),
		"a workflow run's due time":        answer("get", "/api/v2/ansible/workflow-jobs/{id}", false, dueTime...),
		"a listed workflow run's due time": answer("get", "/api/v2/ansible/workflows/{id}/jobs", true, dueTime...),
	} {
		if node["nullable"] != true {
			t.Errorf("%s is %v in the API reference, want it nullable", name, node)
		}
	}
	answer("post", "/api/v2/ansible/schedules/{schedule_id}/actions/run-now", false, lastRun...)
}
