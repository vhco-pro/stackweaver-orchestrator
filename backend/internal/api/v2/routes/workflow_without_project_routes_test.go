// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestWorkflowWithoutProject_Tokens: a workflow whose project was deleted answers a token by what
// the token itself holds in the organization. A key limited to a project holds nothing there, a team
// token holds its team's access and not its owner's, and launching needs job execution, which
// managing job templates does not include.
func TestWorkflowWithoutProject_Tokens(t *testing.T) {
	f := setupScopedTokens(t)
	workflow := models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: f.project.ID, Name: "orphan-" + uuid.NewString()[:8]}
	node := models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"}
	for _, row := range []any{&workflow, &node} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	if err := f.h.db.Model(&models.AnsibleWorkflow{}).Where("id = ?", workflow.ID).Update("project_id", nil).Error; err != nil {
		t.Fatalf("clear the workflow's project: %v", err)
	}

	team := func(access models.TeamOrganizationAccess) string {
		t.Helper()
		team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "orphan-" + uuid.NewString()[:8]}
		access.ID, access.TeamID = uuid.New(), team.ID
		for _, row := range []any{&team, &access} {
			if err := f.h.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		_, token, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
		if err != nil {
			t.Fatalf("mint a team token: %v", err)
		}
		return token
	}
	organization, path := "org:"+f.org.ID.String(), "/api/v2/ansible/workflows/"+workflow.ID.String()
	change := map[string]any{"data": map[string]any{"type": "ansible-workflows", "attributes": map[string]any{"description": "changed"}}}

	const ok, created, refused = http.StatusOK, http.StatusCreated, http.StatusForbidden
	for _, tc := range []struct {
		name, token         string
		read, write, launch int
	}{
		{"a key limited to the project it had", f.scopedKey(t, "project:"+f.project.ID.String()+":admin"), refused, refused, refused},
		{"a team without access", team(models.TeamOrganizationAccess{}), refused, refused, refused},
		{"a team that reads job templates", team(models.TeamOrganizationAccess{ReadAnsibleJobTemplates: true}), ok, refused, refused},
		{"a team that manages job templates", team(models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true}), ok, ok, refused},
		{"a team that manages jobs", team(models.TeamOrganizationAccess{ManageAnsibleJobs: true}), refused, refused, created},
		{"an organization key that reads", f.scopedKey(t, organization+":read"), ok, refused, refused},
		{"an organization key that writes", f.scopedKey(t, organization+":write"), ok, ok, created},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := f.do(t, tc.token, http.MethodGet, path, nil); rec.Code != tc.read {
				t.Errorf("GET = %d, want %d (%s)", rec.Code, tc.read, rec.Body)
			}
			if rec := f.do(t, tc.token, http.MethodPatch, path, change); rec.Code != tc.write {
				t.Errorf("PATCH = %d, want %d (%s)", rec.Code, tc.write, rec.Body)
			}
			if rec := f.do(t, tc.token, http.MethodPost, path+"/launch", nil); rec.Code != tc.launch {
				t.Errorf("launch = %d, want %d (%s)", rec.Code, tc.launch, rec.Body)
			}
			// Only one run at a time is allowed, so the next caller starts from none.
			if err := f.h.db.Where("workflow_id = ?", workflow.ID).Delete(&models.AnsibleWorkflowJob{}).Error; err != nil {
				t.Fatalf("clear the runs: %v", err)
			}
		})
	}
}
