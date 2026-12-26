// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
)

// The 422 of an attribute a client can show at its field (#1600): the error's source.pointer names the
// attribute, and for a list the entry.

const (
	imageCollectionSummary = "An entry of ansible-image-collections is not a collection name. The pointer names the entry."
	subscriptionSummary    = "azure-subscription-id is not a UUID."
)

func imageCollectionCase(route, method string, attributes map[string]any) errorCase {
	attributes["ansible-image-collections"] = []string{"azure.azcollection", "azcollection"}
	return errorCase{
		route: method + " " + route, name: "invalid-image-collection", summary: imageCollectionSummary, status: http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, method, w.path(route), document("projects", attributes))
		},
	}
}

func subscriptionCase(route, method string, attributes map[string]any) errorCase {
	attributes["azure-subscription-id"] = "production"
	attributes["mechanism"] = "azure-workload-identity"
	attributes["reference"] = true
	return errorCase{
		route: method + " " + route, name: "invalid-subscription", summary: subscriptionSummary, status: http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, method, w.path(route), document("identity-bindings", attributes))
		},
	}
}

func init() {
	registerErrorCases(
		imageCollectionCase("/api/v2/organizations/:name/projects", http.MethodPost, map[string]any{"name": "golden-refused"}),
		imageCollectionCase("/api/v2/organizations/:name/projects/:project_name", http.MethodPatch, map[string]any{}),
		imageCollectionCase("/api/v2/projects/:id", http.MethodPatch, map[string]any{}),
		subscriptionCase("/api/v2/agent-pools/:id/identity-bindings", http.MethodPost, map[string]any{"name": "golden-refused", "service-account": "sw-golden-refused"}),
		subscriptionCase("/api/v2/identity-bindings/:id", http.MethodPatch, map[string]any{}),
	)
}
