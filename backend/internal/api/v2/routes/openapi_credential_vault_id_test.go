// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries a vault credential's vault ID (#1284, AC-09), in the embedded
// document and in the published copy alike, and says where it applies and that it cannot be changed.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOpenAPICredentialVaultID(t *testing.T) {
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
			const collection, item = "/api/v2/organizations/{name}/ansible/credentials", "/api/v2/ansible/credentials/{id}"

			for _, write := range [][2]string{{collection, "post"}, {item, "patch"}} {
				attributes := openAPINode(t, doc, "paths", write[0], write[1], "requestBody", "content", "application/vnd.api+json", "schema",
					"properties", "data", "properties", "attributes")
				vaultID, ok := openAPINode(t, attributes, "properties")["vault-id"].(map[string]any)
				if !ok {
					t.Errorf("%s %s accepts no vault-id", write[1], write[0])
				} else if !isStringSchema(vaultID["type"]) {
					t.Errorf("%s %s describes vault-id as %v, want a string", write[1], write[0], vaultID)
				}
				if required, _ := attributes["required"].([]any); slices.Contains(required, any("vault-id")) {
					t.Errorf("%s %s requires vault-id", write[1], write[0])
				}
				description, _ := openAPINode(t, doc, "paths", write[0], write[1])["description"].(string)
				for _, sentence := range []string{
					"`vault-id` applies only to a credential of type `vault`",
					"cannot be changed after the credential is created",
				} {
					if !strings.Contains(description, sentence) {
						t.Errorf("the description of %s %s does not say %q: %s", write[1], write[0], sentence, description)
					}
				}
			}

			for _, read := range []struct{ path, method, status string }{{collection, "post", "201"}, {item, "patch", "200"}, {item, "get", "200"}} {
				answers := openAPINode(t, doc, "paths", read.path, read.method, "responses", read.status, "content", "application/json", "schema",
					"properties", "data", "properties", "attributes", "properties")
				if vaultID, ok := answers["vault-id"].(map[string]any); !ok || !isStringSchema(vaultID["type"]) {
					t.Errorf("%s %s answers vault-id as %v, want a string", read.method, read.path, answers["vault-id"])
				}
			}
		})
	}
}

// isStringSchema reports whether a schema's type is a string, or a string or null.
func isStringSchema(schemaType any) bool {
	if types, ok := schemaType.([]any); ok {
		return slices.Contains(types, any("string")) && !slices.ContainsFunc(types, func(t any) bool { return t != "string" && t != "null" })
	}
	return schemaType == "string"
}
