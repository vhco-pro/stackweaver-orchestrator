// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAPICacheDropRetry(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"backend/internal/api/v2/openapi/spec.json", "docs/api-reference/openapi.json"} {
		t.Run(rel, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // G304: the repository's own reference files
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			const path = "/api/v2/runner/cache/promotions/{id}/drop"
			op := openAPINode(t, doc, "paths", path, "post")
			desc, _ := op["description"].(string)
			for _, want := range []string{
				"503 can also mean the drop committed",
				"a repeat request returns 200 with `{\"status\":\"dropped\"}`",
			} {
				if !strings.Contains(desc, want) {
					t.Errorf("cache drop description %q does not mention %q", desc, want)
				}
			}
			openAPINode(t, doc, "paths", path, "post", "responses", "503")
		})
	}
}
