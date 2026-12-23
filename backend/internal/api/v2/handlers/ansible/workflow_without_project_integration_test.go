// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestWorkflowWithoutProject_AnswersByOrganizationAccess covers a workflow whose project is gone:
// deleting a project clears the workflow's project_id. No project access applies to it, so the
// caller's organization access decides who reads, changes and deletes it.
func TestWorkflowWithoutProject_AnswersByOrganizationAccess(t *testing.T) {
	f := setupWorkflowUpdate(t)

	var workflow models.AnsibleWorkflow
	if err := f.db.First(&workflow, "id = ?", f.workflowID).Error; err != nil {
		t.Fatalf("loading the workflow: %v", err)
	}
	if err := f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow.ID).Update("project_id", nil).Error; err != nil {
		t.Fatalf("clearing the workflow's project: %v", err)
	}

	// member adds a user to the workflow's organization through one team with the given access.
	member := func(name string, access models.TeamOrganizationAccess) uuid.UUID {
		t.Helper()
		sfx := uuid.NewString()[:8]
		user := &models.User{ID: uuid.New(), ZitadelSubject: "wfnp-" + sfx, Email: "wfnp-" + sfx + "@test.local"}
		team := &models.Team{ID: uuid.New(), OrganizationID: workflow.OrganizationID, Name: name + "-" + sfx}
		access.ID, access.TeamID = uuid.New(), team.ID
		t.Cleanup(func() {
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
			f.db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
			f.db.Where("id = ?", team.ID).Delete(&models.Team{})
			f.db.Where("id = ?", user.ID).Delete(&models.User{})
		})
		for _, row := range []any{
			user, team, &access,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: workflow.OrganizationID, UserID: user.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		} {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
		return user.ID
	}

	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "wfnp-out-" + uuid.NewString()[:8], Email: "wfnp-out-" + uuid.NewString()[:8] + "@test.local"}
	if err := f.db.Create(outsider).Error; err != nil {
		t.Fatalf("seeding the outsider: %v", err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", outsider.ID).Delete(&models.User{}) })

	const rename = `{"data":{"type":"ansible-workflows","attributes":{"description":"still editable"}}}`
	path := "/api/v2/ansible/workflows/" + workflow.ID.String()
	stored := func() bool {
		var n int64
		if err := f.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow.ID).Count(&n).Error; err != nil {
			t.Fatalf("counting the workflow: %v", err)
		}
		return n == 1
	}

	// The last caller of the table deletes the workflow, so the refusals come first.
	for _, tc := range []struct {
		name                string
		user                uuid.UUID
		read, write, remove int
	}{
		{"no membership", outsider.ID, http.StatusForbidden, http.StatusForbidden, http.StatusForbidden},
		{"credentials only", member("creds", models.TeamOrganizationAccess{ManageAnsibleCredentials: true}), http.StatusForbidden, http.StatusForbidden, http.StatusForbidden},
		{"reads job templates", member("read", models.TeamOrganizationAccess{ReadAnsibleJobTemplates: true}), http.StatusOK, http.StatusForbidden, http.StatusForbidden},
		{"organization owner", f.owner, http.StatusOK, http.StatusOK, 0},
		{"manages job templates", member("manage", models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true}), http.StatusOK, http.StatusOK, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, body := storedAsSentCall(t, f.router, http.MethodGet, path, tc.user, ""); code != tc.read {
				t.Errorf("GET = %d, want %d (%s)", code, tc.read, body)
			}
			if code, body := storedAsSentCall(t, f.router, http.MethodGet, path+"/nodes", tc.user, ""); code != tc.read {
				t.Errorf("GET nodes = %d, want %d (%s)", code, tc.read, body)
			}
			if code, body := storedAsSentCall(t, f.router, http.MethodPatch, path, tc.user, rename); code != tc.write {
				t.Errorf("PATCH = %d, want %d (%s)", code, tc.write, body)
			}
			if tc.remove == 0 {
				return
			}
			if code, body := storedAsSentCall(t, f.router, http.MethodDelete, path, tc.user, ""); code != tc.remove {
				t.Errorf("DELETE = %d, want %d (%s)", code, tc.remove, body)
			}
			if want := tc.remove != http.StatusNoContent; stored() != want {
				t.Errorf("workflow stored = %t after DELETE, want %t", !want, want)
			}
		})
	}
}
