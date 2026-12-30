// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestOpenAPISSHKeyAssignmentContract holds the API reference to what an SSH key assignment takes:
// data.attributes.id is required, null unassigns the key, and a body without it is a 422.
func TestOpenAPISSHKeyAssignmentContract(t *testing.T) {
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
	operation := []string{"paths", "/api/v2/workspaces/{id}/relationships/ssh-key", "patch"}
	attributes := openAPINode(t, doc, append(slices.Clone(operation), "requestBody", "content", "application/vnd.api+json",
		"schema", "properties", "data", "properties", "attributes")...)
	if required, _ := attributes["required"].([]any); !slices.Contains(required, any("id")) {
		t.Errorf("data.attributes requires %v, want id", attributes["required"])
	}
	if id := openAPINode(t, attributes, "properties", "id"); id["type"] != "string" || id["nullable"] != true {
		t.Errorf("data.attributes.id is %v, want a nullable string", id)
	}
	openAPINode(t, doc, append(slices.Clone(operation), "responses", "422")...)
}
