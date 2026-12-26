// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The generated API reference says what a job's source-commit is (#1616, AC-10): the commit the job is
// bound to, which is no proof that the job ran, on the read of one job and in the lists, in the embedded
// document and in the published copy alike.
func TestOpenAPIJobSourceCommitDescription(t *testing.T) {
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
			for path, data := range map[string][]string{
				"/api/v2/ansible/jobs/{id}":                 {"data"},
				"/api/v2/organizations/{name}/ansible/jobs": {"data", "items"},
			} {
				keys := []string{"paths", path, "get", "responses", "200", "content", "application/json", "schema", "properties"}
				attr := openAPINode(t, doc, append(append(keys, data...), "properties", "attributes", "properties", "source-commit")...)
				said, _ := attr["description"].(string)
				for _, rule := range []string{"bound to", "published when it was launched", "its own capture", "Empty until", "not that the job ran"} {
					if !strings.Contains(said, rule) {
						t.Errorf("GET %s describes source-commit as %q, which does not say %q", path, said, rule)
					}
				}
			}
		})
	}
}
