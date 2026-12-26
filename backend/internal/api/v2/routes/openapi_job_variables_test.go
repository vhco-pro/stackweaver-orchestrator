// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The generated API reference has the members of #1620 (AC-09, AC-12): how a job was launched and the
// workflow run it belongs to, and the variables preview's list of what a job sets itself with the mark of
// an entry that is not passed to it, in the embedded document and in the published copy alike.
func TestOpenAPIJobVariables(t *testing.T) {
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
			answer := func(path string, keys ...string) map[string]any {
				t.Helper()
				return openAPINode(t, doc, append([]string{"paths", path, "get", "responses", "200", "content", "application/json", "schema", "properties"}, keys...)...)
			}
			says := func(what string, node map[string]any, words ...string) {
				t.Helper()
				said, _ := node["description"].(string)
				for _, word := range words {
					if !strings.Contains(said, word) {
						t.Errorf("%s is described as %q, which does not say %q", what, said, word)
					}
				}
			}

			for path, data := range map[string][]string{
				"/api/v2/ansible/jobs/{id}":                 {"data"},
				"/api/v2/organizations/{name}/ansible/jobs": {"data", "items"},
			} {
				says("the launch-type of GET "+path, answer(path, append(data, "properties", "attributes", "properties", "launch-type")...),
					"manual", "relaunch", "scheduled", "workflow", "webhook", "callback", "any other value")
				answer(path, append(data, "properties", "relationships", "properties", "workflow-job")...)
			}

			const preview = "/api/v2/ansible/job-templates/{id}/effective-variables"
			variables := []string{"meta", "properties", "effective-variables", "properties"}
			list := answer(preview, append(variables, "job-variables")...)
			if list["type"] != "array" {
				t.Errorf("job-variables is of type %v, want an array", list["type"])
			}
			says("job-variables", list, "when it is queued", "has no values")
			for _, member := range []string{"name", "condition"} {
				if got := answer(preview, append(variables, "job-variables", "items", "properties", member)...)["type"]; got != "string" {
					t.Errorf("a job variable's %s is of type %v, want a string", member, got)
				}
			}
			reserved := answer(preview, append(variables, "entries", "items", "properties", "reserved")...)
			if reserved["type"] != "boolean" {
				t.Errorf("reserved is of type %v, want a boolean", reserved["type"])
			}
			says("reserved", reserved, "not passed to the job")
		})
	}
}
