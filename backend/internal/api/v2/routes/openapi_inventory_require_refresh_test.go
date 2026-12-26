// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries an inventory's refresh requirement and what a job waits for
// (#1610, AC-13): the setting on what an inventory create and update send and on what a read returns,
// waiting-for on the read of one job but not on a job in a list, and that a job's warnings do not mean it
// ran, in the embedded document and in
// the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPIInventoryRequireRefreshContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	const collection, single = "/api/v2/organizations/{name}/ansible/inventories", "/api/v2/ansible/inventories/{id}"
	attributes := []string{"schema", "properties", "data", "properties", "attributes", "properties"}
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
			at := func(keys ...string) map[string]any { return openAPINode(t, doc, append(keys, attributes...)...) }
			for where, attrs := range map[string]map[string]any{
				"the create request": at("paths", collection, "post", "requestBody", "content", "application/vnd.api+json"),
				"the update request": at("paths", single, "patch", "requestBody", "content", "application/vnd.api+json"),
				"the inventory read": at("paths", single, "get", "responses", "200", "content", "application/json"),
			} {
				if attr, _ := attrs["require-refresh"].(map[string]any); attr["type"] != "boolean" {
					t.Errorf("%s has require-refresh as %v, want a boolean", where, attrs["require-refresh"])
				}
			}

			job := at("paths", "/api/v2/ansible/jobs/{id}", "get", "responses", "200", "content", "application/json")
			waiting, _ := job["waiting-for"].(map[string]any)
			entry, _ := waiting["items"].(map[string]any)
			if waiting["type"] != "array" || entry["type"] != "string" {
				t.Errorf("the read of one job has waiting-for as %v, want a list of strings", job["waiting-for"])
			}
			// A job that its inventory's requirement stopped has warnings too, and never ran.
			warnings, _ := job["inventory-sync-warnings"].(map[string]any)
			if text, _ := warnings["description"].(string); !strings.Contains(text, "also on a job that never started") {
				t.Errorf("inventory-sync-warnings is described as %q, want it to say that a job with warnings may never have started", text)
			}
			const list = "/api/v2/organizations/{name}/ansible/jobs"
			listed := openAPINode(t, doc, "paths", list, "get", "responses", "200", "content", "application/json",
				"schema", "properties", "data", "items", "properties", "attributes", "properties")
			if _, present := listed["waiting-for"]; present {
				t.Errorf("a job of GET %s has waiting-for, want it on the read of one job alone", list)
			}
		})
	}
}
