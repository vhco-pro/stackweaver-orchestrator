// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestFormatAgentPoolResponse_Basic(t *testing.T) {
	poolID := uuid.New()
	orgName := "test-org"
	pool := &models.AgentPool{
		ID:                 poolID,
		OrganizationScoped: true,
		Name:               "production-pool",
		CreatedAt:          time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC),
	}

	resp := formatAgentPoolResponse(pool, orgName, 3)

	// Verify top-level fields
	if resp.ID != poolID.String() {
		t.Errorf("id = %v, want %s", resp.ID, poolID.String())
	}
	if resp.Type != "agent-pools" {
		t.Errorf("type = %v, want agent-pools", resp.Type)
	}

	// Verify attributes
	if resp.Attributes.Name != "production-pool" {
		t.Errorf("attributes.name = %v, want production-pool", resp.Attributes.Name)
	}
	if resp.Attributes.AgentCount != 3 {
		t.Errorf("attributes.agent-count = %v, want 3", resp.Attributes.AgentCount)
	}
	if !resp.Attributes.OrganizationScoped {
		t.Errorf("attributes.organization-scoped = %v, want true", resp.Attributes.OrganizationScoped)
	}

	// Verify relationships
	rels, ok := resp.Relationships.(AgentPoolRelationships)
	if !ok {
		t.Fatal("relationships is not AgentPoolRelationships")
	}
	if rels.Organization.Data == nil {
		t.Fatal("relationships.organization.data is nil")
	}
	if rels.Organization.Data.ID != orgName {
		t.Errorf("organization.data.id = %v, want %s", rels.Organization.Data.ID, orgName)
	}
	if rels.Organization.Data.Type != "organizations" {
		t.Errorf("organization.data.type = %v, want organizations", rels.Organization.Data.Type)
	}

	// Verify links
	links, ok := resp.Links.(jsonapi.SelfLink)
	if !ok {
		t.Fatal("links is not jsonapi.SelfLink")
	}
	expectedSelf := "/api/v2/agent-pools/" + poolID.String()
	if links.Self != expectedSelf {
		t.Errorf("links.self = %v, want %s", links.Self, expectedSelf)
	}
}

func TestFormatAgentPoolResponse_WithAllowedWorkspaces(t *testing.T) {
	pool := &models.AgentPool{
		ID:                 uuid.New(),
		OrganizationScoped: false,
		Name:               "scoped-pool",
		CreatedAt:          time.Now(),
		AllowedWorkspaces: []models.Workspace{
			{ID: "ws-workspace00001", Name: "ws-1"},
			{ID: "ws-workspace00002", Name: "ws-2"},
		},
	}

	resp := formatAgentPoolResponse(pool, "org", 0)
	rels := resp.Relationships.(AgentPoolRelationships)

	if rels.AllowedWorkspaces == nil {
		t.Fatal("relationships should include allowed-workspaces when workspaces are present")
	}
	data := rels.AllowedWorkspaces.Data
	if len(data) != 2 {
		t.Fatalf("allowed-workspaces.data has %d items, want 2", len(data))
	}
	if data[0].ID != "ws-workspace00001" {
		t.Errorf("allowed-workspaces.data[0].id = %v, want ws-workspace00001", data[0].ID)
	}
	if data[0].Type != "workspaces" {
		t.Errorf("allowed-workspaces.data[0].type = %v, want workspaces", data[0].Type)
	}
}

func TestFormatAgentPoolResponse_WithAllowedProjects(t *testing.T) {
	projID := uuid.New()
	pool := &models.AgentPool{
		ID:                 uuid.New(),
		OrganizationScoped: false,
		Name:               "project-pool",
		CreatedAt:          time.Now(),
		AllowedProjects: []models.Project{
			{ID: projID, Name: "project-1"},
		},
	}

	resp := formatAgentPoolResponse(pool, "org", 0)
	rels := resp.Relationships.(AgentPoolRelationships)
	if rels.AllowedProjects == nil {
		t.Fatal("relationships should include allowed-projects when projects are present")
	}
	data := rels.AllowedProjects.Data
	if len(data) != 1 {
		t.Fatalf("allowed-projects.data has %d items, want 1", len(data))
	}
	if data[0].ID != projID.String() {
		t.Errorf("allowed-projects.data[0].id = %v, want %s", data[0].ID, projID.String())
	}
	if data[0].Type != "projects" {
		t.Errorf("allowed-projects.data[0].type = %v, want projects", data[0].Type)
	}
}

func TestFormatAgentPoolResponse_WithExcludedWorkspaces(t *testing.T) {
	pool := &models.AgentPool{
		ID:                 uuid.New(),
		OrganizationScoped: true,
		Name:               "org-pool",
		CreatedAt:          time.Now(),
		ExcludedWorkspaces: []models.Workspace{
			{ID: "ws-excluded00001", Name: "excluded"},
		},
	}

	resp := formatAgentPoolResponse(pool, "org", 0)
	rels := resp.Relationships.(AgentPoolRelationships)
	if rels.ExcludedWorkspaces == nil {
		t.Fatal("relationships should include excluded-workspaces when exclusions are present")
	}
	data := rels.ExcludedWorkspaces.Data
	if len(data) != 1 {
		t.Fatalf("excluded-workspaces.data has %d items, want 1", len(data))
	}
	if data[0].ID != "ws-excluded00001" {
		t.Errorf("excluded-workspaces.data[0].id = %v, want ws-excluded00001", data[0].ID)
	}
}

func TestFormatAgentPoolResponse_NoRelationships(t *testing.T) {
	pool := &models.AgentPool{
		ID:                 uuid.New(),
		OrganizationScoped: true,
		Name:               "empty-pool",
		CreatedAt:          time.Now(),
	}

	resp := formatAgentPoolResponse(pool, "org", 0)
	rels := resp.Relationships.(AgentPoolRelationships)

	// Should only have organization relationship, not allowed/excluded (nil pointers are
	// omitted from the JSON via omitempty)
	if rels.AllowedWorkspaces != nil {
		t.Error("relationships should not include allowed-workspaces when empty")
	}
	if rels.AllowedProjects != nil {
		t.Error("relationships should not include allowed-projects when empty")
	}
	if rels.ExcludedWorkspaces != nil {
		t.Error("relationships should not include excluded-workspaces when empty")
	}
	if rels.Organization.Data == nil {
		t.Error("relationships should always include organization")
	}
}

func TestFormatAgentPoolResponse_ZeroAgentCount(t *testing.T) {
	pool := &models.AgentPool{
		ID:        uuid.New(),
		Name:      "new-pool",
		CreatedAt: time.Now(),
	}

	resp := formatAgentPoolResponse(pool, "org", 0)
	if resp.Attributes.AgentCount != 0 {
		t.Errorf("attributes.agent-count = %v, want 0", resp.Attributes.AgentCount)
	}
}

// A relationship that is sent must carry a data array, and every entry must name an object; a
// malformed relationship never turns into an empty set, which would clear exclusions (#1261, D1).
func TestPoolSetsFromRelationships(t *testing.T) {
	id := uuid.New()
	rel := func(raw string) *jsonAPIRelationship { return &jsonAPIRelationship{Data: json.RawMessage(raw)} }
	tests := []struct {
		name   string
		rels   poolRelationships
		detail string
		check  func(t *testing.T, s repository.PoolSets)
	}{
		{name: "not sent leaves every set alone", check: func(t *testing.T, s repository.PoolSets) {
			if s.AllowedWorkspaces != nil || s.AllowedProjects != nil || s.ExcludedWorkspaces != nil {
				t.Fatalf("sets = %+v, want all nil", s)
			}
		}},
		{name: "explicit empty array clears", rels: poolRelationships{ExcludedWorkspaces: rel(`[]`)}, check: func(t *testing.T, s repository.PoolSets) {
			if s.ExcludedWorkspaces == nil || len(*s.ExcludedWorkspaces) != 0 {
				t.Fatalf("excluded = %v, want an empty set", s.ExcludedWorkspaces)
			}
		}},
		{name: "entries are kept", rels: poolRelationships{AllowedWorkspaces: rel(`[{"id":"ws-a","type":"workspaces"}]`), AllowedProjects: rel(`[{"id":"` + id.String() + `","type":"projects"}]`)}, check: func(t *testing.T, s repository.PoolSets) {
			if len(*s.AllowedWorkspaces) != 1 || (*s.AllowedWorkspaces)[0] != "ws-a" || len(*s.AllowedProjects) != 1 || (*s.AllowedProjects)[0] != id {
				t.Fatalf("sets = %+v", s)
			}
		}},
		{name: "missing data", rels: poolRelationships{ExcludedWorkspaces: &jsonAPIRelationship{}}, detail: "relationship excluded-workspaces must carry a data array"},
		{name: "null data", rels: poolRelationships{ExcludedWorkspaces: rel(`null`)}, detail: "relationship excluded-workspaces must carry a data array"},
		{name: "object data", rels: poolRelationships{AllowedProjects: rel(`{"id":"x"}`)}, detail: "relationship allowed-projects must carry a data array"},
		{name: "empty workspace id", rels: poolRelationships{ExcludedWorkspaces: rel(`[{"id":"","type":"workspaces"}]`)}, detail: "workspace  was not found"},
		{name: "malformed project id", rels: poolRelationships{AllowedProjects: rel(`[{"id":"not-a-uuid","type":"projects"}]`)}, detail: "project not-a-uuid was not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sets, detail := tt.rels.sets()
			if detail != tt.detail {
				t.Fatalf("detail = %q, want %q", detail, tt.detail)
			}
			if tt.check != nil {
				tt.check(t, sets)
			}
		})
	}
}

// A relationship sent as null, or with an entry of the wrong type, is refused like a missing data
// array: it never reads as an omitted relationship (#1261, R-4 F-01).
func TestPoolRelationshipsDecodeSentNull(t *testing.T) {
	tests := map[string]struct{ body, detail string }{
		"null relationship":       {`{"excluded-workspaces": null}`, "relationship excluded-workspaces must carry a data array"},
		"relationship not object": {`{"allowed-projects": []}`, "relationship allowed-projects must carry a data array"},
		"workspace of wrong type": {`{"excluded-workspaces": {"data": [{"id": "ws-a", "type": "projects"}]}}`, "relationship excluded-workspaces takes entries of type workspaces"},
		"project of wrong type":   {`{"allowed-projects": {"data": [{"id": "` + uuid.NewString() + `", "type": "workspaces"}]}}`, "relationship allowed-projects takes entries of type projects"},
		"omitted is still fine":   {`{}`, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var rels poolRelationships
			if err := json.Unmarshal([]byte(tt.body), &rels); err != nil {
				t.Fatalf("decoding: %v", err)
			}
			if _, detail := rels.sets(); detail != tt.detail {
				t.Fatalf("detail = %q, want %q", detail, tt.detail)
			}
		})
	}
}

// TestPoolRelationshipsDocumentedShape: poolRelationships decodes itself, so the API document
// describes it through NullableElem. Both pool write requests must still document the three
// relationships, each as a data array of references, and the shape must name exactly the members
// poolRelationships decodes (#1261).
func TestPoolRelationshipsDocumentedShape(t *testing.T) {
	for name, typ := range map[string]reflect.Type{
		"create": reflect.TypeFor[CreateAgentPoolRequestV2](),
		"update": reflect.TypeFor[UpdateAgentPoolRequestV2](),
	} {
		rels := openapi.SchemaForType(typ).Properties["data"].Properties["relationships"]
		if rels == nil || rels.Opaque {
			t.Fatalf("%s: relationships = %+v, want a documented object", name, rels)
		}
		for _, member := range []string{"allowed-workspaces", "allowed-projects", "excluded-workspaces"} {
			rel := rels.Properties[member]
			if rel == nil || rel.Properties["data"] == nil || rel.Properties["data"].Type != "array" {
				t.Fatalf("%s: %s = %+v, want an object with a data array", name, member, rel)
			}
			if ref := rel.Properties["data"].Items; ref == nil || ref.Properties["id"] == nil || ref.Properties["type"] == nil {
				t.Fatalf("%s: %s entries = %+v, want id and type", name, member, ref)
			}
		}
	}

	tags := func(typ reflect.Type) []string {
		var names []string
		for i := range typ.NumField() {
			tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			names = append(names, tag)
		}
		return names
	}
	if got, want := tags(reflect.TypeFor[poolRelationshipsShape]()), tags(reflect.TypeFor[poolRelationships]()); !slices.Equal(got, want) {
		t.Fatalf("documented members %v, decoded members %v", got, want)
	}
}
