// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries a machine credential's connection settings (#1626, AC-12), in the
// embedded document and in the published copy alike, and no answer in it holds a secret.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOpenAPICredentialConnectionSettings(t *testing.T) {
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
				accepts := openAPINode(t, doc, "paths", write[0], write[1], "requestBody", "content", "application/vnd.api+json", "schema",
					"properties", "data", "properties", "attributes", "properties")
				for _, name := range []string{"become-method", "ssh-become-user", "ssh-port", "ssh-private-key", "ssh-passphrase"} {
					if _, ok := accepts[name]; !ok {
						t.Errorf("%s %s accepts no %s", write[1], write[0], name)
					}
				}
			}

			for _, read := range []struct{ path, method, status string }{{collection, "post", "201"}, {item, "patch", "200"}, {item, "get", "200"}} {
				answers := openAPINode(t, doc, "paths", read.path, read.method, "responses", read.status, "content", "application/json", "schema",
					"properties", "data", "properties", "attributes", "properties")
				for _, name := range []string{"become-method", "ssh-become-user", "ssh-port", "has-ssh-passphrase", "applies-connection-settings"} {
					if _, ok := answers[name]; !ok {
						t.Errorf("%s %s answers no %s", read.method, read.path, name)
					}
				}
				for _, name := range []string{"ssh-private-key", "ssh-passphrase", "password", "become-password", "vault-password"} {
					if _, ok := answers[name]; ok {
						t.Errorf("%s %s answers the secret %s", read.method, read.path, name)
					}
				}
			}

			// The list types a port as the single credential does, although the recorded one has none.
			for path, resource := range map[string][]string{collection: {"properties", "data", "items"}, item: {"properties", "data"}} {
				schema := []string{"paths", path, "get", "responses", "200", "content", "application/json", "schema"}
				port := openAPINode(t, doc, slices.Concat(schema, resource, []string{"properties", "attributes", "properties", "ssh-port"})...)
				if port["type"] != "integer" || port["nullable"] != true {
					t.Errorf("GET %s describes ssh-port as %v, want a nullable integer", path, port)
				}
			}

			for _, write := range [][2]string{{collection, "post"}, {item, "patch"}} {
				refusal := openAPINode(t, doc, "paths", write[0], write[1], "responses", "422", "content", "application/json", "schema",
					"properties", "errors", "items", "properties")
				if _, ok := refusal["detail"]; !ok {
					t.Errorf("the 422 of %s %s has no detail: %v", write[1], write[0], refusal)
				}
				openAPINode(t, doc, "paths", write[0], write[1], "responses", "422", "content", "application/json", "schema",
					"properties", "errors", "items", "properties", "source", "properties", "pointer")
			}

			meta := openAPINode(t, doc, "paths", collection, "get", "responses", "200", "content", "application/json", "schema",
				"properties", "meta", "properties")
			for _, name := range []string{"pagination", "capabilities"} {
				if _, ok := meta[name]; !ok {
					t.Errorf("the credentials list's meta has no %s", name)
				}
			}
		})
	}
}
