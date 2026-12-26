// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The generated API reference carries the provisioning callback contract (#1647, AC-17): the body
// formats a host may send with the key they need, the answer for a new and for an unfinished job, the
// refusals, and the job's callback-address, in the embedded document and in the published copy alike.

package routes_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOpenAPIProvisioningCallbackContract(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatal(err)
	}
	callback := []string{"paths", "/api/v2/ansible/job-templates/{id}/callback", "post"}
	job := []string{"paths", "/api/v2/ansible/jobs/{id}", "get", "responses", "200", "content", "application/json", "schema"}
	attributes := []string{"properties", "data", "properties", "attributes", "properties"}

	for _, rel := range []string{"backend/internal/api/v2/openapi/spec.json", "docs/api-reference/openapi.json"} {
		raw, err := os.ReadFile(filepath.Join(root, rel)) //nolint:gosec // G304: the repository's own two reference files
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		under := func(t *testing.T, base []string, keys ...string) map[string]any {
			t.Helper()
			return openAPINode(t, doc, append(append([]string{}, base...), keys...)...)
		}

		for _, media := range []string{"application/vnd.api+json", "application/json", "application/x-www-form-urlencoded"} {
			t.Run(rel+" request "+media, func(t *testing.T) {
				body := under(t, callback, "requestBody", "content", media, "schema")
				if required, _ := body["required"].([]any); !slices.Contains(required, any("host_config_key")) {
					t.Errorf("the request body requires %v, want host_config_key", required)
				}
				if properties, _ := body["properties"].(map[string]any); properties["host_config_key"] == nil {
					t.Error("the request body has no host_config_key")
				}
			})
		}
		for _, status := range []string{"200", "201"} {
			t.Run(rel+" answer "+status, func(t *testing.T) {
				answer := under(t, callback, append([]string{"responses", status, "content", "application/json", "schema"}, attributes...)...)
				for _, member := range []string{"status", "limit"} {
					if _, ok := answer[member]; !ok {
						t.Errorf("the acknowledgment has no %s", member)
					}
				}
			})
		}
		for _, status := range []string{"400", "403", "404", "409", "422"} {
			t.Run(rel+" refusal "+status, func(t *testing.T) { under(t, callback, "responses", status, "content") })
		}
		t.Run(rel+" relaunch of a callback's job", func(t *testing.T) {
			under(t, []string{"paths", "/api/v2/ansible/jobs/{id}/actions/relaunch", "post"}, "responses", "409", "content", "application/json", "examples", "callback-job")
		})
		t.Run(rel+" job", func(t *testing.T) {
			if _, ok := under(t, job, attributes...)["callback-address"]; !ok {
				t.Error("the job has no callback-address")
			}
		})
	}
}
