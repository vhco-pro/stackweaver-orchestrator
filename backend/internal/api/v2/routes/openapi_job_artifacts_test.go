// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The generated API reference has the members of #1629 (AC-17): what a job published on the read of one
// job and on no list, and what a node was and was not given on the read of a workflow run, in the
// embedded document and in the published copy alike.
func TestOpenAPIJobArtifacts(t *testing.T) {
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
			attributes := func(path string, resource ...string) map[string]any {
				t.Helper()
				keys := append([]string{"paths", path, "get", "responses", "200", "content", "application/json", "schema", "properties"}, resource...)
				return openAPINode(t, doc, append(keys, "properties", "attributes", "properties")...)
			}
			member := func(of map[string]any, name, kind string, words ...string) map[string]any {
				t.Helper()
				node, _ := of[name].(map[string]any)
				if node["type"] != kind {
					t.Errorf("%s is of type %v, want %s", name, node["type"], kind)
				}
				said, _ := node["description"].(string)
				for _, word := range words {
					if !strings.Contains(said, word) {
						t.Errorf("%s is described as %q, which does not say %q", name, said, word)
					}
				}
				return node
			}

			job := attributes("/api/v2/ansible/jobs/{id}", "data")
			member(job, "artifacts", "object", "set_stats", "Only the read of one job")
			member(job, "artifacts-hidden", "boolean", "_ansible_no_log", "secret value the job was given", "can be passed")
			member(job, "artifacts-dropped", "boolean", "64 KiB")
			for _, path := range []string{
				"/api/v2/organizations/{name}/ansible/jobs", "/api/v2/organizations/{name}/ansible/jobs/queue", "/api/v2/projects/{id}/ansible/jobs",
			} {
				list, err := json.Marshal(openAPINode(t, doc, "paths", path, "get", "responses", "200", "content", "application/json", "schema"))
				if err != nil || strings.Contains(string(list), `"artifacts`) {
					t.Errorf("GET %s documents what a job published (%v)", path, err)
				}
			}

			node := attributes("/api/v2/ansible/workflow-jobs/{id}", "included", "items")
			member(node, "hidden-artifact-count", "integer", "not returned")
			member(node, "omitted-artifact-count", "integer", "no entry of withheld-artifact-names", "its name and its reason")
			received := member(node, "received-artifact-names", "array", "set_stats", "accepted", "priority variable set", "Never a value")
			if of, _ := received["items"].(map[string]any); of["type"] != "string" {
				t.Errorf("a received name is of type %v, want string", of["type"])
			}
			withheld := member(node, "withheld-artifact-names", "array", "other-project", "not-prompted", "launch-rule", "too-large")
			entry, _ := withheld["items"].(map[string]any)
			members, _ := entry["properties"].(map[string]any)
			member(members, "name", "string")
			member(members, "reason", "string")
		})
	}
}
