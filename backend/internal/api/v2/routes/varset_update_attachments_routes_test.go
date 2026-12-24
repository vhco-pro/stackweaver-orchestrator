// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// PATCH /varsets/:id with a workspaces or projects relationship makes that list the set's
// attachments, and an empty list removes them all. terraform-provider-tfe stores
// tfe_variable_set.workspace_ids this way (go-tfe VariableSets.UpdateWorkspaces) and reads the list
// back, so an update that ignored it reported success and planned the same change forever.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestVarsetUpdate_ReplacesAttachments(t *testing.T) {
	f := setupScopedTokens(t)
	token := f.scopedKey(t, "org:"+f.org.ID.String()+":write")

	suffix := uuid.NewString()[:8]
	other := models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vsu-other-" + suffix}
	first := models.Workspace{ID: "ws-vsu1" + suffix + "000", ProjectID: f.project.ID, Name: "vsu-first-" + suffix}
	second := models.Workspace{ID: "ws-vsu2" + suffix + "000", ProjectID: f.project.ID, Name: "vsu-second-" + suffix}
	outside := models.Workspace{ID: "ws-vsu3" + suffix + "000", ProjectID: other.ID, Name: "vsu-outside-" + suffix}
	orgSet := models.VariableSet{ID: "varset-vsuo" + suffix + "000", OrganizationID: f.org.ID, Name: "vsu-org-" + suffix, Global: true}
	projectSet := models.VariableSet{
		ID: "varset-vsup" + suffix + "000", OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "vsu-project-" + suffix,
	}
	for _, row := range []any{&other, &first, &second, &outside, &orgSet, &projectSet} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	type list struct {
		Data []struct{ ID, Type string }
	}
	type document struct {
		Data struct {
			Attributes    map[string]any
			Relationships struct{ Workspaces, Projects list }
		}
	}
	ids := func(l list) []string {
		out := []string{}
		for _, ref := range l.Data {
			out = append(out, ref.ID)
		}
		slices.Sort(out)
		return out
	}
	refs := func(typ string, ids ...string) map[string]any {
		data := []map[string]string{}
		for _, id := range ids {
			data = append(data, map[string]string{"type": typ, "id": id})
		}
		return map[string]any{"data": data}
	}
	projectID, otherID := f.project.ID.String(), other.ID.String()

	// The steps build on each other: each starts from the attachments the one before left.
	for _, step := range []struct {
		name                 string
		set                  string
		attributes           map[string]any
		relationships        map[string]any
		want                 int
		workspaces, projects []string
	}{
		{
			"attach, as go-tfe sends it", orgSet.ID,
			map[string]any{"global": false},
			map[string]any{"workspaces": refs("workspaces", first.ID)},
			http.StatusOK,
			[]string{first.ID},
			[]string{},
		},
		{
			"a new list replaces the old one", orgSet.ID, nil,
			map[string]any{"workspaces": refs("workspaces", second.ID, outside.ID, second.ID)},
			http.StatusOK,
			[]string{second.ID, outside.ID},
			[]string{},
		},
		{
			"projects leave the workspaces alone", orgSet.ID, nil,
			map[string]any{"projects": refs("projects", projectID, otherID)},
			http.StatusOK,
			[]string{second.ID, outside.ID},
			sorted(projectID, otherID),
		},
		{
			"no relationship changes no attachment", orgSet.ID,
			map[string]any{"description": "changed"},
			nil,
			http.StatusOK,
			[]string{second.ID, outside.ID},
			sorted(projectID, otherID),
		},
		{
			"a workspace that does not exist changes nothing", orgSet.ID,
			map[string]any{"description": "refused"},
			map[string]any{"workspaces": refs("workspaces", first.ID, "ws-doesnotexist00")},
			http.StatusNotFound,
			[]string{second.ID, outside.ID},
			sorted(projectID, otherID),
		},
		{
			"an empty list removes every workspace", orgSet.ID, nil,
			map[string]any{"workspaces": refs("workspaces")},
			http.StatusOK,
			[]string{},
			sorted(projectID, otherID),
		},
		{
			"an empty list removes every project", orgSet.ID, nil,
			map[string]any{"projects": refs("projects")},
			http.StatusOK,
			[]string{},
			[]string{},
		},
		{
			"a project's set attaches inside its project", projectSet.ID, nil,
			map[string]any{"workspaces": refs("workspaces", first.ID)},
			http.StatusOK,
			[]string{first.ID},
			[]string{},
		},
		{
			"a project's set does not attach outside it", projectSet.ID, nil,
			map[string]any{"workspaces": refs("workspaces", outside.ID)},
			http.StatusUnprocessableEntity,
			[]string{first.ID},
			[]string{},
		},
	} {
		t.Run(step.name, func(t *testing.T) {
			slices.Sort(step.workspaces)
			data := map[string]any{"type": "varsets", "id": step.set}
			if step.attributes != nil {
				data["attributes"] = step.attributes
			}
			if step.relationships != nil {
				data["relationships"] = step.relationships
			}
			check := func(what string, raw []byte) {
				t.Helper()
				var doc document
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("decode the %s: %v\nbody: %s", what, err, raw)
				}
				if got := ids(doc.Data.Relationships.Workspaces); !slices.Equal(got, step.workspaces) {
					t.Errorf("%s lists workspaces %v, want %v", what, got, step.workspaces)
				}
				if got := ids(doc.Data.Relationships.Projects); !slices.Equal(got, step.projects) {
					t.Errorf("%s lists projects %v, want %v", what, got, step.projects)
				}
				if got := doc.Data.Attributes["workspace-count"]; got != float64(len(step.workspaces)) {
					t.Errorf("%s counts %v workspaces, want %d", what, got, len(step.workspaces))
				}
				if got := doc.Data.Attributes["project-count"]; got != float64(len(step.projects)) {
					t.Errorf("%s counts %v projects, want %d", what, got, len(step.projects))
				}
				if doc.Data.Attributes["description"] == "refused" {
					t.Errorf("%s has the description of a refused request", what)
				}
			}

			rec := f.do(t, token, http.MethodPatch, "/api/v2/varsets/"+step.set+"?include=workspaces", map[string]any{"data": data})
			if rec.Code != step.want {
				t.Fatalf("PATCH = %d, want %d\nbody: %s", rec.Code, step.want, rec.Body.String())
			}
			if step.want == http.StatusOK {
				check("answer", rec.Body.Bytes())
			}
			read := f.do(t, token, http.MethodGet, "/api/v2/varsets/"+step.set, nil)
			if read.Code != http.StatusOK {
				t.Fatalf("GET = %d, want 200\nbody: %s", read.Code, read.Body.String())
			}
			check("set read back", read.Body.Bytes())
		})
	}
}

func sorted(ids ...string) []string {
	slices.Sort(ids)
	return ids
}
