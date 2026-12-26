// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The subscription of an Azure identity binding (#1600, D3, AC-07) on every route that carries a
// binding: the create, the update, the read, the pool's list and the organization's list.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

const (
	subscriptionKey = "azure-subscription-id"
	subscriptionOne = "aaaaaaaa-0000-4000-8000-000000000001"
	subscriptionTwo = "aaaaaaaa-0000-4000-8000-000000000002"
)

func TestIdentityBindingSubscription(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "ibs-" + f.sfx, OrganizationScoped: true}
	empty := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "ibs-empty-" + f.sfx, OrganizationScoped: true}
	for _, p := range []*models.AgentPool{pool, empty} {
		if err := f.db.Create(p).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ids := []uuid.UUID{pool.ID, empty.ID}
		f.db.Where("agent_pool_id IN ?", ids).Delete(&models.IdentityBinding{})
		f.db.Where("id IN ?", ids).Delete(&models.AgentPool{})
	})

	orgs := repository.NewOrganizationRepository(f.db)
	h := NewIdentityBindingHandler(repository.NewAgentPoolRepository(f.db), repository.NewIdentityBindingRepository(f.db), f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	h.SetOrganizations(orgs)
	r := platformAdminRouter()
	r.GET("/api/v2/organizations/:name/identity-bindings", h.ListOrganization)
	r.GET("/api/v2/agent-pools/:id/identity-bindings", h.List)
	r.POST("/api/v2/agent-pools/:id/identity-bindings", h.Create)
	r.GET("/api/v2/identity-bindings/:id", h.Get)
	r.PATCH("/api/v2/identity-bindings/:id", h.Update)

	poolPath := "/api/v2/agent-pools/" + pool.ID.String() + "/identity-bindings"
	call := func(method, path string, attrs map[string]any) (int, map[string]any, string) {
		t.Helper()
		body := ""
		if attrs != nil {
			raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "identity-bindings", "attributes": attrs}})
			if err != nil {
				t.Fatal(err)
			}
			body = string(raw)
		}
		rec := platformAdminCall(t, r, method, path, browserAs(f.owner), body)
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("%s %s: %v in %s", method, path, err, rec.Body.String())
		}
		return rec.Code, doc, rec.Body.String()
	}
	attributes := func(resource any) map[string]any {
		t.Helper()
		res, _ := resource.(map[string]any)
		attrs, ok := res["attributes"].(map[string]any)
		if !ok {
			t.Fatalf("no attributes in %v", resource)
		}
		return attrs
	}
	// everywhere reads the binding on its own route and in both lists.
	everywhere := func(when, id, want string) {
		t.Helper()
		_, doc, _ := call(http.MethodGet, "/api/v2/identity-bindings/"+id, nil)
		if got := attributes(doc["data"])[subscriptionKey]; got != want {
			t.Errorf("%s: the binding's %s is %v, want %q", when, subscriptionKey, got, want)
		}
		for _, path := range []string{poolPath, "/api/v2/organizations/" + f.orgA.Name + "/identity-bindings"} {
			_, doc, _ := call(http.MethodGet, path, nil)
			list, _ := doc["data"].([]any)
			i := slices.IndexFunc(list, func(e any) bool { m, _ := e.(map[string]any); return m["id"] == id })
			if i < 0 {
				t.Fatalf("%s: %s does not list binding %s", when, path, id)
			}
			if got := attributes(list[i])[subscriptionKey]; got != want {
				t.Errorf("%s: %s lists %s as %v, want %q", when, path, subscriptionKey, got, want)
			}
		}
	}
	azure := func(name string, extra map[string]any) map[string]any {
		attrs := map[string]any{
			"name": name, "mechanism": models.IdentityMechanismAzureWorkloadIdentity, "service-account": "sw-" + name,
			"annotations": map[string]string{"azure.workload.identity/client-id": "11111111-2222-3333-4444-555555555555"},
		}
		for k, v := range extra {
			attrs[k] = v
		}
		return attrs
	}
	create := func(attrs map[string]any) string {
		t.Helper()
		code, doc, body := call(http.MethodPost, poolPath, attrs)
		if code != http.StatusCreated {
			t.Fatalf("create = %d %s", code, body)
		}
		data, _ := doc["data"].(map[string]any)
		id, _ := data["id"].(string)
		return id
	}
	const pointer = "/data/attributes/" + subscriptionKey
	patch := func(when, id string, attrs map[string]any, want int) string {
		t.Helper()
		code, doc, body := call(http.MethodPatch, "/api/v2/identity-bindings/"+id, attrs)
		if code != want {
			t.Fatalf("%s = %d %s, want %d", when, code, body, want)
		}
		if code == http.StatusUnprocessableEntity && errorPointer(doc) != pointer {
			t.Errorf("%s points at %q, want %q", when, errorPointer(doc), pointer)
		}
		return body
	}

	// Without one it reads as empty; it can be set at creation, changed, left alone and cleared.
	everywhere("created without", create(azure("plain", nil)), "")
	id := create(azure("deploy", map[string]any{subscriptionKey: " " + subscriptionOne + " "}))
	everywhere("created with", id, subscriptionOne)
	patch("changing it", id, map[string]any{subscriptionKey: subscriptionTwo}, http.StatusOK)
	everywhere("changed", id, subscriptionTwo)
	patch("renaming the binding", id, map[string]any{"name": "renamed"}, http.StatusOK)
	everywhere("renamed", id, subscriptionTwo)
	patch("a null", id, map[string]any{subscriptionKey: nil}, http.StatusOK)
	everywhere("after a null", id, subscriptionTwo)
	patch("clearing it", id, map[string]any{subscriptionKey: ""}, http.StatusOK)
	everywhere("cleared", id, "")

	// A value that is not a UUID, and one on another mechanism, are refused and change nothing.
	patch("setting it again", id, map[string]any{subscriptionKey: subscriptionOne}, http.StatusOK)
	for _, bad := range []string{"production", subscriptionOne + "0", "{" + subscriptionOne + "}", strings.ReplaceAll(subscriptionOne, "-", "")} {
		if body := patch("the value "+bad, id, map[string]any{subscriptionKey: bad}, http.StatusUnprocessableEntity); !strings.Contains(body, subscriptionKey) {
			t.Errorf("the refusal of %q does not name %s: %s", bad, subscriptionKey, body)
		}
		if code, doc, body := call(http.MethodPost, poolPath, azure("bad", map[string]any{subscriptionKey: bad})); code != http.StatusUnprocessableEntity || errorPointer(doc) != pointer {
			t.Errorf("creating with %q = %d %s, want 422 at %s", bad, code, body, pointer)
		}
	}
	other := map[string]any{"name": "irsa", "mechanism": models.IdentityMechanismAWSIRSA, "service-account": "sw-irsa", "reference": true, subscriptionKey: subscriptionOne}
	if code, _, body := call(http.MethodPost, poolPath, other); code != http.StatusUnprocessableEntity || !strings.Contains(body, subscriptionKey) {
		t.Errorf("creating an %s binding with a subscription = %d %s, want 422 naming %s", models.IdentityMechanismAWSIRSA, code, body, subscriptionKey)
	}
	delete(other, subscriptionKey)
	irsa := create(other)
	patch("a subscription on another mechanism", irsa, map[string]any{subscriptionKey: subscriptionOne}, http.StatusUnprocessableEntity)
	everywhere("another mechanism", irsa, "")
	// Changing the mechanism away from Azure needs the subscription cleared with it.
	toIRSA := map[string]any{"mechanism": models.IdentityMechanismAWSIRSA, "reference": true}
	patch("leaving Azure with a subscription", id, toIRSA, http.StatusUnprocessableEntity)
	everywhere("after the refusals", id, subscriptionOne)
	toIRSA[subscriptionKey] = ""
	patch("leaving Azure without one", id, toIRSA, http.StatusOK)

	// A binding whose ServiceAccount another manager declares keeps its Kubernetes fields read-only
	// and takes a subscription.
	external := create(azure("external", nil))
	if err := f.db.Model(&models.IdentityBinding{}).Where("id = ?", external).Updates(map[string]any{"declared_externally": true, "external_manager": "argocd-controller"}).Error; err != nil {
		t.Fatal(err)
	}
	patch("a Kubernetes field of an external binding", external, map[string]any{"service-account": "sw-else"}, http.StatusConflict)
	patch("a subscription on an external binding", external, map[string]any{subscriptionKey: subscriptionTwo}, http.StatusOK)
	everywhere("external", external, subscriptionTwo)
	patch("clearing it on an external binding", external, map[string]any{subscriptionKey: ""}, http.StatusOK)
	everywhere("external cleared", external, "")

	// The list says that bindings take a subscription, also for a pool that has none yet.
	for _, path := range []string{"/api/v2/agent-pools/" + empty.ID.String() + "/identity-bindings", poolPath} {
		_, doc, body := call(http.MethodGet, path, nil)
		meta, _ := doc["meta"].(map[string]any)
		capabilities, _ := meta["capabilities"].([]any)
		if !slices.Contains(capabilities, any(subscriptionKey)) {
			t.Errorf("meta of %s has no %s capability: %s", path, subscriptionKey, body)
		}
		if _, ok := meta["pagination"].(map[string]any); !ok {
			t.Errorf("meta of %s lost its pagination: %s", path, body)
		}
	}
}
