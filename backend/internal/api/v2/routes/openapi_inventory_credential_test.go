// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries the cloud credential of a VCS inventory (#1320, AC-16): the
// relationship on what an inventory read returns and on what a create and an update send and answer,
// in the embedded document and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenAPIInventoryCredentialContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	const collection, single = "/api/v2/organizations/{name}/ansible/inventories", "/api/v2/ansible/inventories/{id}"
	const read, sent = "application/json", "application/vnd.api+json"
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
			for where, keys := range map[string][]string{
				"the inventory read":  {single, "get", "responses", "200", "content", read, "schema", "properties", "data"},
				"the inventory list":  {collection, "get", "responses", "200", "content", read, "schema", "properties", "data", "items"},
				"the create's answer": {collection, "post", "responses", "201", "content", read, "schema", "properties", "data"},
				"the update's answer": {single, "patch", "responses", "200", "content", read, "schema", "properties", "data"},
				"the create request":  {collection, "post", "requestBody", "content", sent, "schema", "properties", "data"},
				"the update request":  {single, "patch", "requestBody", "content", sent, "schema", "properties", "data"},
			} {
				data := openAPINode(t, doc, append([]string{"paths"}, keys...)...)
				relationships := openAPINode(t, doc, slices.Concat([]string{"paths"}, keys, []string{"properties", "relationships", "properties"})...)
				credential, _ := relationships["credential"].(map[string]any)
				if credential == nil {
					t.Errorf("%s has no credential relationship", where)
					continue
				}
				// Both recorded values are in the schema: the identifier of a populated relationship, and
				// that it can be null.
				linkage := openAPINode(t, credential, "properties", "data")
				members, _ := linkage["properties"].(map[string]any)
				if linkage["nullable"] != true || members["id"] == nil || members["type"] == nil {
					t.Errorf("%s has the credential %v, want a type and an id, or null", where, linkage)
				}
				if strings.HasSuffix(where, "request") {
					said, _ := credential["description"].(string)
					for _, rule := range []string{"aws, azure, gcp or vmware", "Only a VCS inventory", "identity binding", "422", "right to use credentials", "403"} {
						if !strings.Contains(said, rule) {
							t.Errorf("%s describes the credential as %q, which does not say %q", where, said, rule)
						}
					}
					continue
				}
				if name := openAPINode(t, data, "properties", "attributes", "properties")["credential-name"]; name == nil {
					t.Errorf("%s has no credential-name", where)
				}
			}
			for _, op := range [][]string{{collection, "post"}, {single, "patch"}} {
				examples := openAPINode(t, doc, "paths", op[0], op[1], "responses", "422", "content", read, "examples")
				if examples["credential-not-a-vcs-inventory"] == nil {
					t.Errorf("%s %s has no 422 example of a credential on another type", op[1], op[0])
				}
			}
		})
	}
}
