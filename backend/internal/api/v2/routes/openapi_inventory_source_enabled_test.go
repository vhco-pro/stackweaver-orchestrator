// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries an inventory source's enabled variable and value on its
// create, update and read, and a host's enabled-by-source relationship (#1627, AC-07 and AC-11), in
// the embedded document and in the published copy alike. The two writes say what the settings mean and
// what is refused, and the list names the setting in its meta.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPIInventorySourceEnabledVariable(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	const (
		sources = "/api/v2/ansible/inventories/{id}/sources"
		source  = "/api/v2/ansible/inventory-sources/{source_id}"
		host    = "/api/v2/ansible/hosts/{id}"
	)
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
			request := []string{"requestBody", "content", "application/vnd.api+json", "schema", "properties", "data", "properties"}
			response := func(status string) []string {
				return []string{"responses", status, "content", "application/json", "schema", "properties", "data", "properties"}
			}
			for _, tc := range []struct {
				name, path, method string
				data               []string
			}{
				{"the create request", sources, "post", request},
				{"the create answer", sources, "post", response("201")},
				{"the update request", source, "patch", request},
				{"the update answer", source, "patch", response("200")},
				{"the read", source, "get", response("200")},
			} {
				keys := append(append([]string{"paths", tc.path, tc.method}, tc.data...), "attributes", "properties")
				attributes := openAPINode(t, doc, keys...)
				for _, attribute := range []string{"enabled-var", "enabled-value"} {
					if _, ok := attributes[attribute]; !ok {
						t.Errorf("%s has no %s", tc.name, attribute)
					}
				}
			}
			for path, method := range map[string]string{sources: "post", source: "patch"} {
				description, _ := openAPINode(t, doc, "paths", path, method)["description"].(string)
				for _, statement := range []string{
					"state.name", "at most 255 characters", "neither false, zero, empty nor null", "clears both", "custom source",
				} {
					if !strings.Contains(description, statement) {
						t.Errorf("the description of %s %s does not say %q", method, path, statement)
					}
				}
			}
			// The path the recorded examples use exists on an EC2 host, whose state is under state.
			if strings.Contains(string(raw), "instance_state.name") {
				t.Error("an example names instance_state.name, which no EC2 host has")
			}
			meta := openAPINode(t, doc, "paths", sources, "get", "responses", "200", "content", "application/json", "schema", "properties", "meta", "properties")
			if _, ok := meta["supports"]; !ok {
				t.Error("the list's meta has no supports")
			}
			for method, status := range map[string]string{"get": "200", "patch": "200"} {
				keys := append(append([]string{"paths", host, method}, response(status)...), "relationships", "properties")
				if _, ok := openAPINode(t, doc, keys...)["enabled-by-source"]; !ok {
					t.Errorf("the host's %s answer has no enabled-by-source", method)
				}
			}
		})
	}
}
