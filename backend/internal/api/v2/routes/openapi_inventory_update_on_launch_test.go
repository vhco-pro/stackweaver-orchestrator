// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries update on launch of a VCS inventory (#1321, AC-10): both
// attributes on what an inventory create and update send, with their rules and refusals, and on what a
// read returns, and the entries of a job's inventory sync warnings, in the embedded document and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenAPIInventoryUpdateOnLaunchContract(t *testing.T) {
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
				for name, want := range map[string]string{"update-on-launch": "boolean", "update-cache-timeout": "integer"} {
					attr, _ := attrs[name].(map[string]any)
					if attr["type"] != want {
						t.Errorf("%s has %s as %v, want type %s", where, name, attrs[name], want)
					}
				}
			}

			// What the type cannot state, the member's description does.
			for where, op := range map[string]struct {
				attrs map[string]any
				unset string
			}{
				"the create request": {at("paths", collection, "post", "requestBody", "content", "application/vnd.api+json"), "Absent or null means"},
				"the update request": {at("paths", single, "patch", "requestBody", "content", "application/vnd.api+json"), "Absent or null leaves the stored value"},
			} {
				for name, rules := range map[string][]string{
					"update-on-launch":     {op.unset, "Only a VCS inventory accepts true", "422", "does not wait while the inventory has no VCS connection, repository or path"},
					"update-cache-timeout": {op.unset, "current source", "0 to 2147483647", "Only a VCS inventory accepts a value above 0", "422", "a running one is still shared"},
				} {
					attr, _ := op.attrs[name].(map[string]any)
					said, _ := attr["description"].(string)
					for _, rule := range rules {
						if !strings.Contains(said, rule) {
							t.Errorf("%s describes %s as %q, which does not say %q", where, name, said, rule)
						}
					}
				}
			}
			for _, op := range [][]string{{collection, "post"}, {single, "patch"}} {
				examples := openAPINode(t, doc, "paths", op[0], op[1], "responses", "422", "content", "application/json", "examples")
				for _, name := range []string{"cache-timeout-range", "not-a-vcs-inventory"} {
					if examples[name] == nil {
						t.Errorf("%s %s has no 422 example %s", op[1], op[0], name)
					}
				}
			}

			success := []string{"get", "responses", "200", "content", "application/json", "schema", "properties", "data"}
			warning := []string{"properties", "attributes", "properties", "inventory-sync-warnings", "items", "properties"}
			for where, keys := range map[string][]string{
				"the job list":   slices.Concat([]string{"paths", "/api/v2/organizations/{name}/ansible/jobs"}, success, []string{"items"}, warning),
				"the job detail": slices.Concat([]string{"paths", "/api/v2/ansible/jobs/{id}"}, success, warning),
			} {
				members := openAPINode(t, doc, keys...)
				for name, says := range map[string]string{
					"kind": "inventory_file", "source-id": "Empty when kind is inventory_file", "source-name": "inventory file", "error": "the sync failed; the sync was canceled; the sync did not finish within 30 minutes; the sync could not be requested",
					"failed-at": "", "last-successful-sync-at": "Null when",
				} {
					attr, _ := members[name].(map[string]any)
					said, _ := attr["description"].(string)
					if attr["type"] != "string" || !strings.Contains(said, says) {
						t.Errorf("%s has %s as %v, want a string described with %q", where, name, members[name], says)
					}
				}
				// It is empty for the inventory's own file, so a client that validates formats must not
				// be told it is a UUID.
				if attr, _ := members["source-id"].(map[string]any); attr["format"] != nil {
					t.Errorf("%s has source-id with format %v, want none", where, attr["format"])
				}
				if attr, _ := members["failed-at"].(map[string]any); attr["format"] != "date-time" {
					t.Errorf("%s has failed-at with format %v, want date-time", where, attr["format"])
				}
			}
		})
	}
}
