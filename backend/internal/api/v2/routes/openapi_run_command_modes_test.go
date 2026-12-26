// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries check mode and diff mode of Run Command (#1400, AC-12), in the
// embedded document and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenAPIRunCommandModes(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	const command = "/api/v2/ansible/inventories/{id}/actions/run-command"
	answer := func(status string) []string {
		return []string{"responses", status, "content", "application/json", "schema", "properties", "data"}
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
			attributes := func(path, method string, keys []string, more ...string) map[string]any {
				return openAPINode(t, doc, slices.Concat([]string{"paths", path, method}, keys, more, []string{"properties", "attributes"})...)
			}
			body := []string{"requestBody", "content", "application/vnd.api+json", "schema", "properties", "data"}
			request := attributes(command, "post", body)
			modules := attributes("/api/v2/organizations/{name}/ansible/adhoc-modules", "get", answer("200"))
			for where, c := range map[string]struct {
				schema map[string]any
				names  []string
			}{
				"the request":     {request, []string{"check-mode", "diff-mode"}},
				"the created job": {attributes(command, "post", answer("201")), []string{"check-mode", "diff-mode"}},
				"a job":           {attributes("/api/v2/ansible/jobs/{id}", "get", answer("200")), []string{"check-mode"}},
				"the job list":    {attributes("/api/v2/organizations/{name}/ansible/jobs", "get", answer("200"), "items"), []string{"check-mode"}},
				"the module list": {modules, []string{"supports-check-mode", "supports-diff-mode"}},
			} {
				for _, name := range c.names {
					members, _ := c.schema["properties"].(map[string]any)
					attr, _ := members[name].(map[string]any)
					if attr["type"] != "boolean" || attr["nullable"] == true {
						t.Errorf("%s has %s as %v, want a boolean that is never null", where, name, members[name])
					}
				}
			}
			// What a boolean cannot state, the member's description does.
			for where, c := range map[string]struct {
				schema     map[string]any
				name, says string
			}{
				"the created job":           {attributes(command, "post", answer("201")), "check-mode", "The mode that was requested"},
				"a job":                     {attributes("/api/v2/ansible/jobs/{id}", "get", answer("200")), "check-mode", "The mode that was requested"},
				"the job list":              {attributes("/api/v2/organizations/{name}/ansible/jobs", "get", answer("200"), "items"), "check-mode", "The mode that was requested"},
				"the module list's check":   {modules, "supports-check-mode", "does not say that a module supports check mode"},
				"the module list's diff":    {modules, "supports-diff-mode", "does not say that a module reports differences"},
				"the request's check":       {request, "check-mode", "a module that ignores it can change the hosts"},
				"the request's differences": {request, "diff-mode", "show file contents to everyone who can read the job"},
			} {
				members, _ := c.schema["properties"].(map[string]any)
				attr, _ := members[c.name].(map[string]any)
				if said, _ := attr["description"].(string); !strings.Contains(said, c.says) {
					t.Errorf("%s describes %s as %q, want it to say %q", where, c.name, said, c.says)
				}
			}
			required, _ := request["required"].([]any)
			for _, name := range []string{"check-mode", "diff-mode"} {
				if slices.Contains(required, any(name)) {
					t.Errorf("the request requires %s, want it optional", name)
				}
			}
		})
	}
}
