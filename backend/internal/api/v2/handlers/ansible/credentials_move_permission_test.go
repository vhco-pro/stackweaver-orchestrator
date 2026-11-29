// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Moving a credential to another project needs credential write permission in both projects.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialMovePermission

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestCredentialMovePermission_NeedsWriteInTheDestination(t *testing.T) {
	f := setupNeighbourScope(t)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	var team models.Team
	if err := f.db.First(&team, "organization_id = ? AND name = ?", project.OrganizationID, "owners").Error; err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:6]
	other := &models.Project{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "credmove-" + sfx}
	cred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: project.OrganizationID, ProjectID: &project.ID, Name: "credmove-" + sfx, Type: models.CredentialTypeSSH}
	for _, row := range []any{other, cred} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	// Under another name the team's member holds only the grants on projects.
	if err := f.db.Model(&team).Update("name", "editors-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	reset := func() {
		f.db.Model(&models.AnsibleCredential{}).Where("id = ?", cred.ID).Updates(map[string]any{"project_id": project.ID, "description": "stays"})
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewCredentialHandler(ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte("0123456789abcdef0123456789abcdef")),
		orgRepo, projectRepo, auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router.PATCH("/api/v2/ansible/credentials/:id", h.Update)
	move := func(to uuid.UUID) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/credentials/"+cred.ID.String(),
			neighbourDocument(t, "ansible-credentials", map[string]any{"description": "changed"}, map[string]string{"project": to.String()}, nil))
	}
	stored := func() models.AnsibleCredential {
		var c models.AnsibleCredential
		if err := f.db.First(&c, "id = ?", cred.ID).Error; err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, access := range []string{"", "read"} {
		t.Run("refused with access "+access, func(t *testing.T) {
			reset()
			f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{})
			if access != "" {
				if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: other.ID, Access: &access}).Error; err != nil {
					t.Fatal(err)
				}
			}
			if code, body := move(other.ID); code != http.StatusForbidden {
				t.Errorf("a move = %d, want 403 (%s)", code, body)
			}
			if c := stored(); c.ProjectID == nil || *c.ProjectID != project.ID || c.Description != "stays" {
				t.Errorf("a refused move wrote project %v, description %q", c.ProjectID, c.Description)
			}
		})
	}
	reset()
	if code, body := move(project.ID); code != http.StatusOK {
		t.Errorf("an edit naming the credential's own project = %d, want 200 (%s)", code, body)
	}
	write := "admin"
	f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{})
	if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: other.ID, Access: &write}).Error; err != nil {
		t.Fatal(err)
	}
	if code, body := move(other.ID); code != http.StatusOK {
		t.Errorf("a move with write in both projects = %d, want 200 (%s)", code, body)
	}
	if c := stored(); c.ProjectID == nil || *c.ProjectID != other.ID {
		t.Errorf("after the move the credential is in %v, want %s", c.ProjectID, other.ID)
	}
}
