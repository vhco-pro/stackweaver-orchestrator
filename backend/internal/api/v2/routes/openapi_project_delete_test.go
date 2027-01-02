// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference documents the 409 Conflict refusal of both project delete routes,
// with its condition and recorded example, in the embedded document and in the published copy
// alike (#1599).

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPIProjectDeleteConflict(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{
		"/api/v2/organizations/{name}/projects/{project_name}",
		"/api/v2/projects/{id}",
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
					op := openAPINode(t, doc, "paths", route, "delete")
					desc, _ := op["description"].(string)
					if strings.Contains(desc, "Delete what it owns") {
						t.Errorf("DELETE %s description %q still gives blanket 'Delete what it owns' advice", route, desc)
					}
					for _, want := range []string{
						"Takes no request body.",
						"409",
						"the organization's default project, even after a rename",
						"workspaces",
						"Ansible inventories",
						"Ansible credentials",
						"variable sets",
						"Ansible workflows",
						"Ansible configuration",
						"Move",
						"playbooks",
						"job templates",
						"job history",
						"notification configurations",
					} {
						if !strings.Contains(desc, want) {
							t.Errorf("DELETE %s description %q does not mention %q", route, desc, want)
						}
					}
					resp := openAPINode(t, doc, "paths", route, "delete", "responses", "409")
					if got, _ := resp["description"].(string); got != "Conflict" {
						t.Errorf("DELETE %s 409 description = %q, want Conflict", route, got)
					}
					errProps := openAPINode(t, doc, "paths", route, "delete", "responses", "409", "content", "application/json", "schema", "properties", "errors", "items", "properties")
					for _, field := range []string{"status", "title", "detail"} {
						if _, ok := errProps[field]; !ok {
							t.Errorf("DELETE %s 409 error item schema lacks %q", route, field)
						}
					}
					example := openAPINode(t, doc, "paths", route, "delete", "responses", "409", "content", "application/json", "examples", "owns-resources")
					summary, _ := example["summary"].(string)
					if summary == "" {
						t.Errorf("DELETE %s 409 example owns-resources has no summary", route)
					}
					if strings.Contains(summary, "Delete what it owns") {
						t.Errorf("DELETE %s 409 example summary %q still gives blanket 'Delete what it owns' advice", route, summary)
					}
					val := openAPINode(t, doc, "paths", route, "delete", "responses", "409", "content", "application/json", "examples", "owns-resources", "value")
					errs, _ := val["errors"].([]any)
					if len(errs) != 1 {
						t.Fatalf("DELETE %s 409 example errors = %v, want 1 error", route, errs)
					}
					item, _ := errs[0].(map[string]any)
					if item["status"] != "409" || item["title"] != "Conflict" {
						t.Errorf("DELETE %s 409 example error = %v, want status 409 and title Conflict", route, item)
					}
					detail, _ := item["detail"].(string)
					if !strings.Contains(detail, "Ansible inventories") {
						t.Errorf("DELETE %s 409 example detail = %q, want Ansible inventories named", route, detail)
					}
					if strings.Contains(detail, "Delete what it owns") {
						t.Errorf("DELETE %s 409 example detail %q still gives blanket 'Delete what it owns' advice", route, detail)
					}
					for _, want := range []string{"Move", "where supported", "delete them"} {
						if !strings.Contains(detail, want) {
							t.Errorf("DELETE %s 409 example detail %q does not mention %q", route, detail, want)
						}
					}
				})
			}
		})
	}
}
