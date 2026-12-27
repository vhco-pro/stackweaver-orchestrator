// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference describes forks on job template create/update, direct job launch
// and Run Command, and documents the negative-forks refusals (#1607), in the embedded document
// and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
)

func TestOpenAPIForksContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	body := []string{"requestBody", "content", "application/vnd.api+json", "schema", "properties", "data", "properties", "attributes", "properties", "forks"}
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

			for _, tc := range []struct {
				path, method string
				status       string
				boundType    reflect.Type
				mentions     []string
			}{
				{
					path:      "/api/v2/organizations/{name}/ansible/job-templates",
					method:    "post",
					status:    "422",
					boundType: reflect.TypeFor[ansible.CreateJobTemplateRequest](),
					mentions:  []string{"0", "omission", "null", "negative", "422"},
				},
				{
					path:      "/api/v2/ansible/job-templates/{id}",
					method:    "patch",
					status:    "422",
					boundType: reflect.TypeFor[ansible.UpdateJobTemplateRequest](),
					mentions:  []string{"0", "omitting", "null", "stored value", "negative", "422"},
				},
				{
					path:      "/api/v2/organizations/{name}/ansible/jobs",
					method:    "post",
					status:    "400",
					boundType: reflect.TypeFor[ansible.LaunchJobRequest](),
					mentions:  []string{"0", "omission", "null", "negative", "400"},
				},
				{
					path:     "/api/v2/ansible/inventories/{id}/actions/run-command",
					method:   "post",
					status:   "400",
					mentions: []string{"0", "omission", "null", "negative", "400"},
				},
			} {
				forks := openAPINode(t, doc, slices.Concat([]string{"paths", tc.path, tc.method}, body)...)
				if forks["type"] != "integer" {
					t.Errorf("%s %s forks type = %v, want integer", tc.method, tc.path, forks["type"])
				}
				if forks["nullable"] != true {
					t.Errorf("%s %s forks nullable = %v, want true", tc.method, tc.path, forks["nullable"])
				}
				desc, _ := forks["description"].(string)
				if tc.boundType != nil {
					src := openapi.SchemaForType(tc.boundType).Properties["data"].Properties["attributes"].Properties["forks"]
					if !src.Nullable {
						t.Errorf("%s %s Go type %v forks nullable = false, want true", tc.method, tc.path, tc.boundType)
					}
					if desc != src.Description {
						t.Errorf("%s %s forks description = %q, want %q from Go type", tc.method, tc.path, desc, src.Description)
					}
				}
				lower := strings.ToLower(desc)
				for _, want := range tc.mentions {
					if !strings.Contains(lower, want) {
						t.Errorf("%s %s forks description %q does not mention %q", tc.method, tc.path, desc, want)
					}
				}
				example := openAPINode(t, doc, "paths", tc.path, tc.method, "responses", tc.status, "content", "application/json", "examples", "negative-forks")
				if example["value"] == nil {
					t.Errorf("%s %s response %s lacks negative-forks example value", tc.method, tc.path, tc.status)
				}
			}
		})
	}
}
