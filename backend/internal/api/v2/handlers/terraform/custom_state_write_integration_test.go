// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// As in Terraform Enterprise, the state-versions level "write" of custom access is what creates a state
// version, on a workspace the caller has locked, and it needs no other access to the workspace. The
// levels below it change nothing. Deleting a version removes history that nobody can upload again, so
// it stays with workspace write.
func TestCustomStateVersionsLevel_DecidesWhoWritesState(t *testing.T) {
	const removal = `{"data":{"type":"state-versions","attributes":{"address":"null_resource.a"}}}`
	for _, scope := range []string{"workspace", "project"} {
		t.Run(scope, func(t *testing.T) {
			f := setupStateVersionContract(t)
			if err := f.db.Where("user_id = ?", f.other.ID).Delete(&models.TeamMember{}).Error; err != nil {
				t.Fatal(err)
			}
			var project models.Project
			if err := f.db.Take(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
				t.Fatal(err)
			}
			team := &models.Team{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "state-writers"}
			custom, none := "custom", "none"
			var grant any = &models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.workspace.ID, Access: &custom, StateVersions: &none}
			column := "state_versions"
			if scope == "project" {
				grant = &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project.ID, Access: &custom, WorkspaceStateVersions: &none}
				column = "workspace_state_versions"
			}
			for _, row := range []any{team, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.other.ID}, grant} {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Delete(row) })
			}
			versions := func() (rows []models.StateVersion) {
				t.Helper()
				if err := f.db.Where("workspace_id = ?", f.workspace.ID).Order("version").Find(&rows).Error; err != nil {
					t.Fatal(err)
				}
				return rows
			}
			path := "/workspaces/" + f.workspace.ID + "/state-versions"
			for _, level := range []string{"none", "read-outputs", "read", "write"} {
				if err := f.db.Model(grant).UpdateColumn(column, level).Error; err != nil {
					t.Fatal(err)
				}
				want, stored := http.StatusForbidden, 0
				if level == "write" {
					want, stored = http.StatusCreated, 1
				}
				f.lockBy(t, &f.other.ID)
				if code, body := f.call(t, f.other.ID, http.MethodPost, path, stateDocument(t, 1, "", "")); code != want || len(versions()) != stored {
					t.Errorf("state-versions %s: create = %d with %d versions stored, want %d with %d (%s)", level, code, len(versions()), want, stored, body)
				}
				f.lockBy(t, nil)
				if level != "write" {
					if code, body := f.call(t, f.other.ID, http.MethodPost, path+"/remove-resource", removal); code != want {
						t.Errorf("state-versions %s: remove a resource = %d, want %d (%s)", level, code, want, body)
					}
				}
			}
			if t.Failed() {
				return
			}
			if code, body := f.call(t, f.other.ID, http.MethodPost, path+"/remove-resource", removal); code != http.StatusCreated {
				t.Errorf("state-versions write: remove a resource = %d, want 201 (%s)", code, body)
			}
			first := "/state-versions/" + versions()[0].ID
			if code, body := f.call(t, f.other.ID, http.MethodDelete, first, ""); code != http.StatusForbidden {
				t.Errorf("state-versions write: delete a version = %d, want 403 (%s)", code, body)
			}
			if code, body := f.call(t, f.owner.ID, http.MethodDelete, first, ""); code >= 300 {
				t.Errorf("an owner's delete of a version = %d (%s)", code, body)
			}
		})
	}
}
