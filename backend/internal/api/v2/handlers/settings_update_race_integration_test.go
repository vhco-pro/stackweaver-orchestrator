// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A PATCH of an organization or a project writes only what it changes, so it never reverts an edit
// that commits while it is in flight (E-03 in docs/internal/analysis/lost-update-race-audit.md).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run 'TestSettingsUpdateRace'

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestSettingsUpdateRace(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "settingsrace-"+f.sfx)
	var project models.Project
	if err := f.db.First(&project, "organization_id = ?", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	orgRepo, projectRepo, teamRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db)
	projects := &ProjectHandlerV2{
		projectRepo: projectRepo, orgRepo: orgRepo, teamRepo: teamRepo,
		authService: auth.NewService(repository.NewUserRepository(f.db)), rbacService: rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo),
	}
	router := storedAsSentRouter()
	router.PATCH("/organizations/:name/projects/:project_name", projects.Update)
	router.PATCH("/projects/:id", projects.UpdateByID)

	for _, tc := range []struct {
		name, table, set, path, typ string
		id                          uuid.UUID
		attr                        string
		want                        any
		router                      http.Handler
	}{
		{"organization", "organizations", "collaborator_auth_policy = 'two_factor_mandatory'", "/api/v2/organizations/" + org.Name, "organizations", org.ID, "collaborator-auth-policy", "two_factor_mandatory", f.router},
		{"project by name", "projects", "run_timeout = 900", "/organizations/" + org.Name + "/projects/" + project.Name, "projects", project.ID, "run-timeout", float64(900), router},
		{"project by ID", "projects", "run_timeout = 1200", "/projects/" + project.ID.String(), "projects", project.ID, "run-timeout", float64(1200), router},
	} {
		t.Run(tc.name, func(t *testing.T) {
			description := "edited " + tc.name
			holder := dbtest.HoldRow(t, f.db, tc.table, tc.id, tc.set)
			var code int
			var body []byte
			holder.CommitBehind(t, f.db, func() {
				code, body = storedAsSentCall(t, tc.router, http.MethodPatch, tc.path, f.creator.ID,
					`{"data":{"type":"`+tc.typ+`","attributes":{"description":"`+description+`"}}}`)
			})
			if code != http.StatusOK {
				t.Fatalf("PATCH = %d (%s)", code, body)
			}
			var n int64
			if err := f.db.Raw("SELECT count(*) FROM "+tc.table+" WHERE id = ? AND description = ? AND "+tc.set, tc.id, description).Scan(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("the PATCH reverted the other edit (%s) or was lost", tc.set)
			}
			if _, attrs := storedAsSentResource(t, body); attrs[tc.attr] != tc.want {
				t.Errorf("the response has %s %v, want the stored %v", tc.attr, attrs[tc.attr], tc.want)
			}
		})
	}
}

func TestSettingsUpdateRace_ExplicitCredentialPolicyConflicts(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "settingspolicy-"+f.sfx)
	holder := dbtest.HoldRow(t, f.db, "organizations", org.ID, "allow_stored_vcs_credentials_on_agent_pools = true")
	var code int
	var body []byte
	holder.CommitBehind(t, f.db, func() {
		code, body = storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organizations/"+org.Name, f.creator.ID,
			`{"data":{"type":"organizations","attributes":{"allow-stored-vcs-credentials-on-agent-pools":false}}}`)
	})
	if code != http.StatusConflict || !strings.Contains(string(body), `"edit_conflict"`) {
		t.Fatalf("PATCH = %d (%s), want 409 edit_conflict", code, body)
	}
	if err := f.db.Take(org, "id = ?", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !org.AllowStoredVCSCredentialsOnAgentPools {
		t.Fatal("the rejected PATCH changed the credential policy")
	}
}
