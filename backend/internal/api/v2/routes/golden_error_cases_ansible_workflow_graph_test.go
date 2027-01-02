// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

func init() {
	const route = "PUT /api/v2/ansible/workflows/:id/graph"
	gate := func() map[string]any { return map[string]any{"node-type": "approval", "identifier": "gate"} }
	send := func(t *testing.T, w *writeRun, doc map[string]any) *http.Request {
		return w.jsonRequest(t, http.MethodPut, w.path("/api/v2/ansible/workflows/:id/graph"), doc)
	}
	registerErrorCases(
		errorCase{
			route: route, name: "value-not-taken", status: http.StatusBadRequest,
			summary: "A node has a value that its job template does not ask for.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := ansibleGraphDocument(t, w, map[string]any{"node-type": "job_template", "identifier": "gate", "limit": "web"})
				nodes := doc["data"].(map[string]any)["relationships"].(map[string]any)["nodes"].(map[string]any)["data"].([]any)
				related(map[string]any{"data": nodes[len(nodes)-1]}, "job-template", "ansible-job-templates", w.id("job-templates"))
				ansibleStored(t, w, "UPDATE ansible_job_templates SET ask_limit_on_launch = false WHERE id = ?", w.id("job-templates"))
				return send(t, w, doc)
			},
		},
		errorCase{
			route: route, name: "workflow-changed", status: http.StatusConflict,
			summary: "Somebody else changed the workflow after it was read, and nothing is written.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := ansibleGraphDocument(t, w, gate())
				doc["data"].(map[string]any)["attributes"] = map[string]any{"graph-revision": "an-earlier-revision"}
				return send(t, w, doc)
			},
		},
		errorCase{
			route: route, name: "node-not-valid", status: http.StatusUnprocessableEntity,
			summary: "A node is not valid, here because its time limit is too large.",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				attributes := gate()
				attributes["approval-timeout"] = 1 << 31
				return send(t, w, ansibleGraphDocument(t, w, attributes))
			},
		},
	)
}
