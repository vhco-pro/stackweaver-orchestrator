// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries the inventory_sync schedule contract (#1112, AC-07 and
// AC-09): the create request's inventory-id, the schedule's inventory-id attribute, inventory
// relationship and last-run-error, and the schedule list's schedule-types meta, in the embedded
// document and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// openAPINode follows a document by keys from root, resolving every local $ref on the way.
func openAPINode(t *testing.T, doc map[string]any, keys ...string) map[string]any {
	t.Helper()
	node := doc
	for i, key := range keys {
		node = resolveOpenAPIRef(t, doc, node)
		next, ok := node[key].(map[string]any)
		if !ok {
			t.Fatalf("no %q under %s", key, strings.Join(keys[:i], " > "))
		}
		node = next
	}
	return resolveOpenAPIRef(t, doc, node)
}

func resolveOpenAPIRef(t *testing.T, doc, node map[string]any) map[string]any {
	t.Helper()
	ref, ok := node["$ref"].(string)
	if !ok {
		return node
	}
	target := doc
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		next, ok := target[part].(map[string]any)
		if !ok {
			t.Fatalf("unresolvable $ref %s", ref)
		}
		target = next
	}
	return target
}

func TestOpenAPIInventorySyncScheduleContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"backend/internal/api/v2/openapi/spec.json", "docs/api-reference/openapi.json"} {
		t.Run(rel, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // G304: the repository's own two reference files
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			collection := "/api/v2/organizations/{name}/ansible/schedules"
			runNow := "/api/v2/ansible/schedules/{schedule_id}/actions/run-now"

			request := openAPINode(t, doc, "paths", collection, "post", "requestBody", "content", "application/vnd.api+json", "schema",
				"properties", "data", "properties", "attributes", "properties")
			if _, ok := request["inventory-id"]; !ok {
				t.Error("the create request has no inventory-id")
			}

			created := openAPINode(t, doc, "paths", collection, "post", "responses", "201", "content", "application/json", "schema",
				"properties", "data", "properties")
			if _, ok := openAPINode(t, doc, "paths", collection, "post", "responses", "201", "content", "application/json", "schema",
				"properties", "data", "properties", "attributes", "properties")["inventory-id"]; !ok {
				t.Error("the created schedule has no inventory-id attribute")
			}
			if rels, ok := created["relationships"].(map[string]any); !ok || openAPINode(t, rels, "properties")["inventory"] == nil {
				t.Error("the created schedule has no inventory relationship")
			}

			ran := openAPINode(t, doc, "paths", runNow, "post", "responses", "200", "content", "application/json", "schema",
				"properties", "data", "properties", "attributes", "properties")
			if _, ok := ran["last-run-error"]; !ok {
				t.Error("the Run now answer has no last-run-error")
			}

			meta := openAPINode(t, doc, "paths", collection, "get", "responses", "200", "content", "application/json", "schema",
				"properties", "meta", "properties")
			if _, ok := meta["schedule-types"]; !ok {
				t.Error("the schedule list's meta has no schedule-types")
			}
		})
	}
}
