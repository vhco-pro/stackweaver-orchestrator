// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The permissions an organization key reports for itself follow its level (#1481, AC-09).
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestEffectivePermissions

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestEffectivePermissions_FollowTheKeyLevel(t *testing.T) {
	f := setupAgentPrepFixture(t)
	owner := f.operatorOwner(t)
	member := f.orgUser(t, "effperm-member-")
	operators := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "effperm-" + uuid.NewString()[:8]}
	access := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: operators.ID, ManageTeams: true, ManageProjects: true, ReadWorkspaces: true}
	for _, row := range []any{operators, access} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", access.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("id = ?", operators.ID).Delete(&models.Team{})
	})
	f.join(t, operators.ID, member)

	orgs, teams, projects := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), orgs, projects, teams)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(keys)
	h := &OrganizationHandlerV2{orgRepo: orgs, authService: authService, rbacService: rbac.NewServiceWithTeams(orgs, teams, projects)}
	r := gin.New()
	r.Use(authService.AuthenticateMiddleware())
	r.GET("/api/v2/organizations/:name/effective-permissions", h.GetEffectivePermissions)
	t.Cleanup(func() { f.db.Where("user_id IN ?", []uuid.UUID{owner, member}).Delete(&models.APIKey{}) })

	var org models.Organization
	if err := f.db.First(&org, "id = ?", f.orgA).Error; err != nil {
		t.Fatal(err)
	}
	key := func(user uuid.UUID, scopes ...string) string {
		t.Helper()
		_, token, err := keys.CreateAPIKey(user, "effperm-"+uuid.NewString()[:8], scopes, nil)
		if err != nil {
			t.Fatalf("mint a key with %v: %v", scopes, err)
		}
		return token
	}
	_, personal, err := keys.CreateUserToken(owner, "effperm-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint a personal token: %v", err)
	}

	set := func(names ...string) map[string]bool {
		out := map[string]bool{"org:admin": false} // always answered
		for _, name := range names {
			out[name] = true
		}
		return out
	}
	plus := func(base map[string]bool, names ...string) map[string]bool {
		out := set(names...)
		for name, granted := range base {
			out[name] = out[name] || granted
		}
		return out
	}
	read := set(
		"org:read-ansible", "org:read-projects", "org:read-workspaces", "org:access-secret-teams",
		"ansible:playbook:read", "ansible:inventory:read", "ansible:credential:read", "ansible:job-template:read",
		"ansible:job:read", "ansible:schedule:read",
	)
	write := plus(
		read,
		"org:manage-ansible", "org:manage-projects", "org:manage-workspaces", "org:manage-providers", "org:manage-modules",
		"org:manage-policies", "org:manage-policy-overrides", "org:manage-run-tasks",
		"ansible:playbook:write", "ansible:inventory:write", "ansible:credential:write", "ansible:job-template:write",
		"ansible:job:execute", "ansible:adhoc:execute", "ansible:schedule:write",
	)
	// Read and write keys omit this admin-level permission.
	const manageWorkloadIdentity = "org:manage-workload-identity"
	admin := plus(
		write,
		"org:admin", "org:manage-teams", "org:manage-membership", "org:manage-organization-access",
		"org:manage-vcs-settings", "org:manage-agent-pools", manageWorkloadIdentity,
	)
	teamRead := set("org:read-projects", "project:read", "variable_sets_read", "org:read-workspaces", "workspace:read",
		"run:read", "state_versions", "full_state_read", "variables", "sentinel_mocks")
	teamWrite := plus(teamRead, "org:manage-projects", "variable_sets")
	teamAdmin := plus(teamWrite, "org:manage-teams", "org:manage-membership")
	teamAdmin[manageWorkloadIdentity] = false

	orgScope, teamScope := "org:"+f.orgA.String()+":", "team:"+operators.ID.String()+":"
	for _, tc := range []struct {
		name, token string
		want        map[string]bool
	}{
		{"a read key of an owner", key(owner, orgScope+"read"), read},
		{"a write key of an owner", key(owner, orgScope+"write"), write},
		{"an admin key of an owner", key(owner, orgScope+"admin"), admin},
		{"a write key of an owner with launcher registration", key(owner, orgScope+"write", orgScope+"runner:register"), write},
		{"a personal token of an owner", personal, admin},
		{"a team-scoped read key", key(member, teamScope+"read"), teamRead},
		{"a team-scoped write key", key(member, teamScope+"write"), teamWrite},
		{"a team-scoped admin key", key(member, teamScope+"admin"), teamAdmin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/organizations/"+org.Name+"/effective-permissions", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			var doc struct {
				Data struct {
					ID, Type   string
					Attributes map[string]bool
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("got %d (%v), want 200.\nbody: %s", rec.Code, err, rec.Body.String())
			}
			if doc.Data.ID != org.ID.String() || doc.Data.Type != "effective-permissions" {
				t.Errorf("got the resource %s %s", doc.Data.Type, doc.Data.ID)
			}
			for name, got := range doc.Data.Attributes {
				if want, ok := tc.want[name]; !ok || got != want {
					t.Errorf("%s: got %v, want %v (listed: %v)", name, got, want, ok)
				}
			}
			for name := range tc.want {
				if _, ok := doc.Data.Attributes[name]; !ok {
					t.Errorf("%s is missing", name)
				}
			}
		})
	}
}
