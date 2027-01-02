// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A null project makes a credential organization-wide, which takes the organization's Manage Ansible.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialOrganizationWide

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/stretchr/testify/require"
)

func TestCredentialOrganizationWide(t *testing.T) {
	f := setupCredentialUse(t)
	require.NoError(t, f.db.Model(&models.Organization{}).Where("id = ?", f.org).
		UpdateColumn("default_project_id", f.projectID).Error)
	require.NoError(t, f.db.Model(&models.Project{}).Where("id = ?", f.sibling).
		UpdateColumn("name", "default").Error)
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewCredentialHandler(ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte("0123456789abcdef0123456789abcdef")),
		orgRepo, projectRepo, auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router.POST("/api/v2/organizations/:name/ansible/credentials", h.Create)
	f.router.PATCH("/api/v2/ansible/credentials/:id", h.Update)

	const inNoProject = `,"relationships":{"project":{"data":null}}`
	create := func(relationships string) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/credentials",
			`{"data":{"type":"ansible-credentials","attributes":{"name":"orgwide-`+uuid.NewString()[:8]+`","credential-type":"ssh"}`+relationships+`}}`)
	}
	update := func(relationships string) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/credentials/"+f.ownCred.String(),
			`{"data":{"type":"ansible-credentials","attributes":{"description":"changed"}`+relationships+`}}`)
	}
	project := func(id string) string {
		t.Helper()
		var stored models.AnsibleCredential
		if err := f.db.First(&stored, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		if stored.ProjectID == nil {
			return ""
		}
		return stored.ProjectID.String()
	}
	created := func(body []byte) string {
		t.Helper()
		var doc struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Data.ID
	}
	manageAnsible := &models.TeamOrganizationAccess{ManageAnsible: true}

	f.grant(t, manageAnsible, nil)
	code, body := create(inNoProject)
	assertStatus(t, "a create with a null project", code, body, http.StatusCreated)
	if got := project(created(body)); got != "" {
		t.Errorf("a credential created with a null project is in %s, want organization-wide", got)
	}
	code, body = create("")
	assertStatus(t, "a create without a project", code, body, http.StatusCreated)
	id := created(body)
	t.Cleanup(func() {
		f.db.Where("id = ?", id).Delete(&models.AnsibleCredential{})
	})
	if got := project(id); got != f.projectID.String() {
		t.Errorf("a credential created without a project is in %q, want the default project", got)
	}

	// Credential write in the project alone does not reach the other projects.
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
	code, body = update(inNoProject)
	assertStatus(t, "making it organization-wide with a project grant", code, body, http.StatusForbidden)
	code, body = update("")
	assertStatus(t, "an edit that names no project", code, body, http.StatusOK)
	if got := project(f.ownCred.String()); got != f.projectID.String() {
		t.Errorf("the credential is in %q, want its own project", got)
	}

	f.grant(t, manageAnsible, nil)
	code, body = update(inNoProject)
	assertStatus(t, "making it organization-wide with Manage Ansible", code, body, http.StatusOK)
	if got := project(f.ownCred.String()); got != "" {
		t.Errorf("the credential is in %s, want organization-wide", got)
	}
	code, body = update(`,"relationships":{"project":{"data":{"type":"projects","id":"` + f.sibling.String() + `"}}}`)
	assertStatus(t, "limiting it to a project", code, body, http.StatusOK)
	if got := project(f.ownCred.String()); got != f.sibling.String() {
		t.Errorf("the credential is in %q, want the named project", got)
	}
}
