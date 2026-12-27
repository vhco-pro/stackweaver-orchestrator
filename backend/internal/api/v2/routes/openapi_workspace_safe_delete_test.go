// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference documents the 409 Conflict refusal of both workspace safe-delete
// routes when a workspace still manages infrastructure, with recorded examples, in the embedded
// document and in the published copy alike (#1599).

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPIWorkspaceSafeDeleteConflict(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{
		"/api/v2/organizations/{name}/workspaces/{workspace_name}/actions/safe-delete",
		"/api/v2/workspaces/{id}/actions/safe-delete",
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
			for _, route := range routes {
				t.Run(route, func(t *testing.T) {
					op := openAPINode(t, doc, "paths", route, "post")
					desc, _ := op["description"].(string)
					for _, want := range []string{
						"Takes no request body.",
						"409",
						"infrastructure",
						"successful destroy",
						"leaves the real infrastructure running",
						"state and run history",
						"organization owner",
						"allow-force-delete-workspaces",
					} {
						if !strings.Contains(desc, want) {
							t.Errorf("POST %s description %q does not mention %q", route, desc, want)
						}
					}
					if strings.Contains(route, "{workspace_name}") && !strings.Contains(desc, "`force-delete`") {
						t.Errorf("POST %s description %q does not mention the saved `force-delete` attribute", route, desc)
					}
					resp := openAPINode(t, doc, "paths", route, "post", "responses", "409")
					if got, _ := resp["description"].(string); got != "Conflict" {
						t.Errorf("POST %s 409 description = %q, want Conflict", route, got)
					}
					errProps := openAPINode(t, doc, "paths", route, "post", "responses", "409", "content", "application/json", "schema", "properties", "errors", "items", "properties")
					for _, field := range []string{"status", "title", "detail"} {
						if _, ok := errProps[field]; !ok {
							t.Errorf("POST %s 409 error item schema lacks %q", route, field)
						}
					}
					example := openAPINode(t, doc, "paths", route, "post", "responses", "409", "content", "application/json", "examples", "active-infrastructure")
					if summary, _ := example["summary"].(string); summary == "" {
						t.Errorf("POST %s 409 example active-infrastructure has no summary", route)
					}
					val := openAPINode(t, doc, "paths", route, "post", "responses", "409", "content", "application/json", "examples", "active-infrastructure", "value")
					errs, _ := val["errors"].([]any)
					if len(errs) != 1 {
						t.Fatalf("POST %s 409 example errors = %v, want 1 error", route, errs)
					}
					item, _ := errs[0].(map[string]any)
					if item["status"] != "409" || item["title"] != "Conflict" {
						t.Errorf("POST %s 409 example error = %v, want status 409 and title Conflict", route, item)
					}
					if detail, _ := item["detail"].(string); !strings.Contains(detail, "active infrastructure") {
						t.Errorf("POST %s 409 example detail = %q, want active infrastructure named", route, detail)
					}
				})
			}
		})
	}
}
