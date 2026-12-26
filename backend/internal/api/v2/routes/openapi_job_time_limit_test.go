// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries a job's time limit (#1618, AC-14): the four members on a job read
// and in a job list, and the operator's maximum on the platform settings, in the embedded document and
// in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAPIJobTimeLimitContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	response := []string{"get", "responses", "200", "content", "application/json", "schema", "properties", "data"}
	attributes := []string{"properties", "attributes", "properties"}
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
			at := func(path string, keys ...string) map[string]any {
				return openAPINode(t, doc, append(append([]string{"paths", path}, response...), append(keys, attributes...)...)...)
			}
			for where, attrs := range map[string]map[string]any{
				"a job":               at("/api/v2/ansible/jobs/{id}"),
				"the job list":        at("/api/v2/organizations/{name}/ansible/jobs", "items"),
				"the platform's read": openAPINode(t, doc, append(append([]string{"paths", "/api/v2/platform/settings"}, response...), append(attributes, "deployment", "properties")...)...),
			} {
				want := map[string]string{"timeout-seconds": "integer", "timeout-level": "string", "timed-out": "boolean", "timeout-phase": "string"}
				if where == "the platform's read" {
					want = map[string]string{"run-timeout-max": "integer"}
				}
				for name, kind := range want {
					attr, _ := attrs[name].(map[string]any)
					if attr["type"] != kind {
						t.Errorf("%s has %s as %v, want type %s", where, name, attrs[name], kind)
					}
				}
			}
		})
	}
}
