// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

const conflictingPatchIDCase = "conflicting-body-id"

func init() {
	registerPatchConflictCases()

	for _, path := range []string{"/api/v2/varsets/:id", "/api/v2/organizations/:name/varsets/:id"} {
		registerErrorCases(errorCase{
			route: "PATCH " + path, name: conflictingPatchIDCase,
			summary: "The body ID identifies a different variable set.", status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				body := document("varsets", map[string]any{"description": "Refused edit"})
				body["data"].(map[string]any)["id"] = "varset-conflict"
				return w.jsonRequest(t, http.MethodPatch, w.path(path), body)
			},
		})
	}
	const varsPath = "/api/v2/ansible/job-templates/:id/vars"
	registerErrorCases(errorCase{
		route: "PATCH " + varsPath + "/:variable_id", name: conflictingPatchIDCase,
		summary: "The body ID identifies a different template variable.", status: http.StatusBadRequest,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			vars := w.path(varsPath)
			id := ansibleCreated(t, w, vars, document("vars", map[string]any{"key": "app_version", "value": "1.4.2"}))
			body := document("vars", map[string]any{"description": "Refused edit"})
			body["data"].(map[string]any)["id"] = "var-conflict"
			return w.jsonRequest(t, http.MethodPatch, vars+"/"+id, body)
		},
	})
}

// Reuse the successful write's preparation so the request reaches the ID guard.
func registerPatchConflictCases() {
	for _, path := range []string{
		"/api/v2/admin/terraform-versions/:id",
		"/api/v2/agent-pools/:id",
		"/api/v2/ansible/credential-types/:id",
		"/api/v2/ansible/credentials/:id",
		"/api/v2/ansible/hosts/:id",
		"/api/v2/ansible/job-templates/:id",
		"/api/v2/ansible/playbooks/:id",
		"/api/v2/ansible/workflows/:id",
		"/api/v2/git-credentials/:id",
		"/api/v2/identity-bindings/:id",
		"/api/v2/notification-configurations/:id",
		"/api/v2/oidc-configurations/:id",
		"/api/v2/organizations/:name",
		"/api/v2/organizations/:name/registry/modules/:module_name/:provider",
		"/api/v2/organizations/:name/varsets/:id/relationships/vars/:variable_id",
		"/api/v2/projects/:id",
		"/api/v2/projects/:id/relationships/team-access/:access_id",
		"/api/v2/pull-secrets/:id",
		"/api/v2/run-images/:id",
		"/api/v2/runners/:id",
		"/api/v2/ssh-keys/:id",
		"/api/v2/task-results/:id/callback",
		"/api/v2/tasks/:id",
		"/api/v2/tasks/:id/plan-data",
		"/api/v2/team-projects/:id",
		"/api/v2/team-workspaces/:id",
		"/api/v2/teams/:id",
		"/api/v2/varsets/:id/relationships/vars/:variable_id",
		"/api/v2/vcs-connections/:id",
		"/api/v2/workspaces/:id/relationships/ssh-key",
		"/api/v2/workspaces/:id/relationships/team-access/:access_id",
		"/api/v2/workspaces/:id/tasks/:tid",
	} {
		route := "PATCH " + path
		summary := "The body ID identifies a different resource."
		if path == "/api/v2/varsets/:id/relationships/vars/:variable_id" ||
			path == "/api/v2/organizations/:name/varsets/:id/relationships/vars/:variable_id" {
			summary = "The body ID identifies a different variable."
		}
		registerErrorCases(errorCase{
			route: route, name: conflictingPatchIDCase, summary: summary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				if path == "/api/v2/vcs-connections/:id" {
					id := infraCreateVCSConnection(t, w)
					body := document("vcs-connections", map[string]any{"organization-scoped": false})
					body["data"].(map[string]any)["id"] = "another-resource"
					return w.jsonRequest(t, http.MethodPatch, "/api/v2/vcs-connections/"+id, body)
				}
				i := slices.IndexFunc(writeCases, func(wc writeCase) bool { return wc.route == route })
				if i < 0 {
					t.Fatalf("no write case for %s", route)
				}
				req := writeCases[i].prepare(t, w)
				defer req.Body.Close()
				var body map[string]any
				decoder := json.NewDecoder(req.Body)
				decoder.UseNumber()
				if err := decoder.Decode(&body); err != nil {
					t.Fatalf("decoding the request for %s: %v", route, err)
				}
				data, ok := body["data"].(map[string]any)
				if !ok {
					t.Fatalf("no data object in the request for %s", route)
				}
				data["id"] = "another-resource"
				conflict := w.jsonRequest(t, req.Method, req.URL.RequestURI(), body)
				conflict.Header = req.Header.Clone()
				return conflict
			},
		})
	}
}
