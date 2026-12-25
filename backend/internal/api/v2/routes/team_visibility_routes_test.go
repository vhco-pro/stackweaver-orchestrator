// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Team reads, through the router the server mounts, follow Terraform Enterprise's rule for secret
// teams: a member of the organization sees the visible teams and the secret teams they belong
// to, and the full set takes an owner, or the secret teams permission together with a team
// management permission.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// listedTeams returns the names of every team the token lists, and the total the listing reports.
func listedTeams(t *testing.T, f *scopedTokensFixture, token string) (names map[string]bool, total int) {
	t.Helper()
	rec := f.do(t, token, http.MethodGet, "/api/v2/organizations/"+f.org.Name+"/teams?page[size]=100", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET teams = %d.\nbody: %s", rec.Code, rec.Body.String())
	}
	var doc struct {
		Data []struct {
			Attributes struct {
				Name string `json:"name"`
			} `json:"attributes"`
		} `json:"data"`
		Meta struct {
			Pagination struct {
				TotalCount int `json:"total-count"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("teams body is not JSON: %v", err)
	}
	names = map[string]bool{}
	for _, team := range doc.Data {
		names[team.Attributes.Name] = true
	}
	return names, doc.Meta.Pagination.TotalCount
}

func TestTeamReads_SecretTeamsFollowTheirVisibility(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	insider := models.User{ID: uuid.New(), ZitadelSubject: "insider-" + s, Email: "insider-" + s + "@test.local"}
	secret := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vis-secret-" + s, Visibility: "secret"}
	visible := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "vis-open-" + s, Visibility: "organization"}
	for _, row := range []any{
		&insider, &secret, &visible,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: insider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: secret.ID, UserID: insider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: visible.ID, UserID: insider.ID},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, insiderToken, err := f.keys.CreateUserToken(insider.ID, "insider-"+s, nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	_, secretTeamToken, err := f.keys.CreateTeamToken(f.owner.ID, secret.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the secret team's token: %v", err)
	}

	reads := func(team models.Team) []string {
		return []string{
			"/api/v2/organizations/" + f.org.Name + "/teams/" + team.Name,
			"/api/v2/teams/" + team.ID.String(),
			"/api/v2/teams/" + team.ID.String() + "?include=users,organization-memberships",
			"/api/v2/teams/" + team.ID.String() + "/relationships/organization-memberships",
		}
	}

	outsiders := map[string]string{
		"a member of another team":                       f.memberToken(t, models.TeamOrganizationAccess{}),
		"a member who manages teams":                     f.memberToken(t, models.TeamOrganizationAccess{ManageTeams: true, ManageMembership: true}),
		"a member with only the secret teams permission": f.memberToken(t, models.TeamOrganizationAccess{AccessSecretTeams: true}),
		"the token of another team":                      f.teamToken(t, ""),
	}
	for name, token := range outsiders {
		t.Run(name+" does not see a secret team", func(t *testing.T) {
			names, total := listedTeams(t, f, token)
			if names[secret.Name] {
				t.Errorf("the team list shows the secret team")
			}
			if !names[visible.Name] {
				t.Errorf("the team list omits the visible team")
			}
			if total != len(names) {
				t.Errorf("the list reports %d teams and returns %d", total, len(names))
			}
			for _, path := range reads(secret) {
				if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusNotFound {
					t.Errorf("GET %s = %d, want 404.\nbody: %s", path, rec.Code, rec.Body.String())
				}
			}
			for _, path := range reads(visible) {
				if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusOK {
					t.Errorf("GET %s = %d, want 200.\nbody: %s", path, rec.Code, rec.Body.String())
				}
			}
		})
	}

	insiders := map[string]string{
		"a member of the secret team":                           insiderToken,
		"the secret team's own token":                           secretTeamToken,
		"an owner":                                              f.h.token,
		"a team manager with the secret teams permission":       f.memberToken(t, models.TeamOrganizationAccess{ManageTeams: true, AccessSecretTeams: true}),
		"a membership manager with the secret teams permission": f.memberToken(t, models.TeamOrganizationAccess{ManageMembership: true, AccessSecretTeams: true}),
	}
	for name, token := range insiders {
		t.Run(name+" sees the secret team", func(t *testing.T) {
			names, total := listedTeams(t, f, token)
			if !names[secret.Name] || !names[visible.Name] {
				t.Errorf("the team list shows secret=%v visible=%v, want both", names[secret.Name], names[visible.Name])
			}
			if total != len(names) {
				t.Errorf("the list reports %d teams and returns %d", total, len(names))
			}
			for _, path := range append(reads(secret), reads(visible)...) {
				if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != http.StatusOK {
					t.Errorf("GET %s = %d, want 200.\nbody: %s", path, rec.Code, rec.Body.String())
				}
			}
		})
	}

	// Changing a team takes seeing it: the permissions that manage teams and their members
	// reach secret teams only together with the secret teams permission.
	patch := map[string]any{"data": map[string]any{"type": "teams", "attributes": map[string]any{"description": "changed"}}}
	member := map[string]any{"data": []map[string]any{{"type": "users", "id": insider.Email}}}
	t.Run("a team manager without the secret teams permission changes no secret team", func(t *testing.T) {
		token := outsiders["a member who manages teams"]
		byID := "/api/v2/teams/" + secret.ID.String()
		byName := "/api/v2/organizations/" + f.org.Name + "/teams/" + secret.Name
		for _, call := range []struct {
			method, path string
			body         any
		}{
			{http.MethodPatch, byID, patch},
			{http.MethodPatch, byName, patch},
			{http.MethodPost, byID + "/relationships/users", member},
			{http.MethodDelete, byID + "/relationships/users", member},
			{http.MethodPost, byID + "/relationships/organization-memberships", map[string]any{"data": []map[string]any{}}},
			{http.MethodDelete, byID + "/relationships/organization-memberships", map[string]any{"data": []map[string]any{}}},
			{http.MethodDelete, byName, nil},
			{http.MethodDelete, byID, nil},
		} {
			if rec := f.do(t, token, call.method, call.path, call.body); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404.\nbody: %s", call.method, call.path, rec.Code, rec.Body.String())
			}
		}
		// Nor does the caller give a secret team access to a workspace or project.
		grants := []struct {
			path string
			body map[string]any
		}{
			{"/api/v2/team-workspaces", map[string]any{"data": map[string]any{
				"type": "team-workspaces", "attributes": map[string]any{"access": "read"},
				"relationships": map[string]any{
					"team":      map[string]any{"data": map[string]any{"type": "teams", "id": secret.ID.String()}},
					"workspace": map[string]any{"data": map[string]any{"type": "workspaces", "id": f.wsInQ.ID}},
				},
			}}},
			{"/api/v2/team-projects", map[string]any{"data": map[string]any{
				"type": "team-projects", "attributes": map[string]any{"access": "read"},
				"relationships": map[string]any{
					"team":    map[string]any{"data": map[string]any{"type": "teams", "id": secret.ID.String()}},
					"project": map[string]any{"data": map[string]any{"type": "projects", "id": f.other.ID.String()}},
				},
			}}},
		}
		for _, grant := range grants {
			// The workspace route refuses a caller who does not administer the workspace first.
			if rec := f.do(t, token, http.MethodPost, grant.path, grant.body); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
				t.Errorf("POST %s for the secret team = %d, want a refusal.\nbody: %s", grant.path, rec.Code, rec.Body.String())
			}
		}
		var granted int64
		f.h.db.Model(&models.TeamWorkspaceAccess{}).Where("team_id = ?", secret.ID).Count(&granted)
		if granted != 0 {
			t.Errorf("the secret team was given access to %d workspaces", granted)
		}
		f.h.db.Model(&models.TeamProjectAccess{}).Where("team_id = ?", secret.ID).Count(&granted)
		if granted != 0 {
			t.Errorf("the secret team was given access to %d projects", granted)
		}
		var kept models.Team
		if err := f.h.db.Preload("Members").First(&kept, "id = ?", secret.ID).Error; err != nil {
			t.Fatalf("the secret team is gone: %v", err)
		}
		if kept.Description != secret.Description || len(kept.Members) != 1 {
			t.Errorf("the secret team was changed: description %q, %d members", kept.Description, len(kept.Members))
		}
		// The same caller changes a visible team.
		if rec := f.do(t, token, http.MethodPatch, "/api/v2/teams/"+visible.ID.String(), patch); rec.Code != http.StatusOK {
			t.Errorf("PATCH the visible team = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("a team manager with the secret teams permission changes a secret team", func(t *testing.T) {
		token := insiders["a team manager with the secret teams permission"]
		if rec := f.do(t, token, http.MethodPatch, "/api/v2/teams/"+secret.ID.String(), patch); rec.Code != http.StatusOK {
			t.Errorf("PATCH the secret team = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})

	// The team access lists hide the rows of secret teams by the same rule.
	read := "read"
	secretWSAccess := models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: secret.ID, WorkspaceID: f.wsInP.ID, Access: &read}
	secretPJAccess := models.TeamProjectAccess{ID: uuid.New(), TeamID: secret.ID, ProjectID: f.project.ID, Access: &read}
	for _, row := range []any{
		&secretWSAccess,
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: visible.ID, WorkspaceID: f.wsInP.ID, Access: &read},
		&secretPJAccess,
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: visible.ID, ProjectID: f.project.ID, Access: &read},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	// An existing grant of a secret team cannot be read, changed or deleted by a caller who does
	// administer the workspace or project but does not see the team, and the row survives.
	t.Run("an existing grant of a hidden team is not reachable", func(t *testing.T) {
		// A caller who manages teams and administers the workspace and project, but has no secret
		// teams permission and is not in the secret team.
		adminLvl := "admin"
		au := models.User{ID: uuid.New(), ZitadelSubject: "ga-" + uuid.NewString()[:8], Email: "ga-" + uuid.NewString()[:8] + "@test.local"}
		at := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "grantadmin-" + uuid.NewString()[:8]}
		for _, row := range []any{
			&au, &at,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: au.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: at.ID, UserID: au.ID},
			&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: at.ID, ManageTeams: true},
			&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: at.ID, WorkspaceID: f.wsInP.ID, Access: &adminLvl},
			&models.TeamProjectAccess{ID: uuid.New(), TeamID: at.ID, ProjectID: f.project.ID, Access: &adminLvl},
		} {
			if err := f.h.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		_, token, err := f.keys.CreateUserToken(au.ID, "grantadmin-"+uuid.NewString()[:8], nil)
		if err != nil {
			t.Fatalf("mint a user token: %v", err)
		}
		cases := []struct {
			name, path, patchType string
		}{
			{"team-workspace by id", "/api/v2/team-workspaces/" + secretWSAccess.ID.String(), "team-workspaces"},
			{"team-project by id", "/api/v2/team-projects/" + secretPJAccess.ID.String(), "team-projects"},
		}
		for _, tc := range cases {
			patch := map[string]any{"data": map[string]any{"type": tc.patchType, "attributes": map[string]any{"access": "write"}}}
			for _, call := range []struct {
				method string
				body   any
			}{{http.MethodGet, nil}, {http.MethodPatch, patch}, {http.MethodDelete, nil}} {
				if rec := f.do(t, token, call.method, tc.path, call.body); rec.Code != http.StatusNotFound {
					t.Errorf("%s %s (%s) = %d, want 404.\nbody: %s", call.method, tc.name, tc.path, rec.Code, rec.Body.String())
				}
			}
		}
		var n int64
		f.h.db.Model(&models.TeamWorkspaceAccess{}).Where("id = ?", secretWSAccess.ID).Count(&n)
		if n != 1 {
			t.Errorf("the hidden team's workspace grant was removed")
		}
		f.h.db.Model(&models.TeamProjectAccess{}).Where("id = ?", secretPJAccess.ID).Count(&n)
		if n != 1 {
			t.Errorf("the hidden team's project grant was removed")
		}
	})

	// The team's notification settings answer as a missing team to a caller who does not see it.
	t.Run("a hidden team's notification settings are not reachable", func(t *testing.T) {
		token := outsiders["a member who manages teams"]
		if rec := f.do(t, token, http.MethodGet, "/api/v2/teams/"+secret.ID.String()+"/notification-configurations", nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET a hidden team's notifications = %d, want 404.\nbody: %s", rec.Code, rec.Body.String())
		}
		if rec := f.do(t, token, http.MethodGet, "/api/v2/teams/"+visible.ID.String()+"/notification-configurations", nil); rec.Code != http.StatusOK {
			t.Errorf("GET a visible team's notifications = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	accessLists := []string{
		"/api/v2/team-workspaces?filter[workspace][id]=" + f.wsInP.ID,
		"/api/v2/team-projects?filter[project][id]=" + f.project.ID.String(),
	}
	for name, sees := range map[string]bool{
		"a member who manages teams":                      false,
		"a team manager with the secret teams permission": true,
		"an owner": true,
	} {
		t.Run(name+" and the team access lists", func(t *testing.T) {
			token := outsiders[name]
			if sees {
				token = insiders[name]
			}
			for _, path := range accessLists {
				body := f.body(t, token, path)
				if got := strings.Contains(body, secret.ID.String()); got != sees {
					t.Errorf("GET %s shows the secret team's access: %v, want %v", path, got, sees)
				}
				if !strings.Contains(body, visible.ID.String()) {
					t.Errorf("GET %s omits the visible team's access", path)
				}
			}
		})
	}

	// The organization-memberships listing shows a member's secret teams only to a caller who
	// sees them: a manage-membership caller without the secret teams permission does not.
	t.Run("organization memberships hide a secret team", func(t *testing.T) {
		manageMembership := f.memberToken(t, models.TeamOrganizationAccess{ManageMembership: true})
		for _, path := range []string{
			"/api/v2/organizations/" + f.org.Name + "/organization-memberships?page[size]=100",
		} {
			body := f.body(t, manageMembership, path)
			if strings.Contains(body, secret.ID.String()) {
				t.Errorf("GET %s shows the secret team", path)
			}
			if !strings.Contains(body, visible.ID.String()) {
				t.Errorf("GET %s omits the visible team", path)
			}
		}
		// An owner sees it.
		owner := f.body(t, f.h.token, "/api/v2/organizations/"+f.org.Name+"/organization-memberships?page[size]=100")
		if !strings.Contains(owner, secret.ID.String()) {
			t.Errorf("an owner's membership listing omits the secret team")
		}
	})

	// The Ansible job-template team-access list hides a secret team's row the same way, even
	// though its rows carry only a team id.
	t.Run("job-template team access hides a secret team", func(t *testing.T) {
		for _, oa := range []*models.TeamOrganizationAccess{
			{ID: uuid.New(), TeamID: secret.ID, ReadAnsible: true},
			{ID: uuid.New(), TeamID: visible.ID, ReadAnsible: true},
		} {
			if err := f.h.db.Create(oa).Error; err != nil {
				t.Fatalf("seed team org access: %v", err)
			}
		}
		inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "vis-inv-" + s, Type: "static"}
		pb := models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "vis-pb-" + s}
		tmpl := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: pb.ID, InventoryID: inv.ID, Name: "vis-tmpl-" + s}
		for _, row := range []any{&inv, &pb, &tmpl} {
			if err := f.h.db.Create(row).Error; err != nil {
				t.Fatalf("seed %T: %v", row, err)
			}
		}
		path := "/api/v2/ansible/job-templates/" + tmpl.ID.String() + "/access"
		reader := f.memberToken(t, models.TeamOrganizationAccess{ManageTeams: true, ReadAnsible: true})
		body := f.body(t, reader, path)
		if strings.Contains(body, secret.ID.String()) {
			t.Errorf("the template access list shows the secret team to a caller who may not see it")
		}
		if !strings.Contains(body, visible.ID.String()) {
			t.Errorf("the template access list omits the visible team")
		}
		if owner := f.body(t, f.h.token, path); !strings.Contains(owner, secret.ID.String()) {
			t.Errorf("an owner's template access list omits the secret team")
		}
	})

	// A team manager without the secret teams permission cannot create a secret team, nor turn a
	// visible team secret: the team would vanish from them. An owner can.
	t.Run("creating or turning a team secret needs the permission", func(t *testing.T) {
		manager := f.memberToken(t, models.TeamOrganizationAccess{ManageTeams: true})
		createSecret := map[string]any{"data": map[string]any{"type": "teams", "attributes": map[string]any{"name": "new-secret-" + uuid.NewString()[:8], "visibility": "secret"}}}
		if rec := f.do(t, manager, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams", createSecret); rec.Code != http.StatusForbidden {
			t.Errorf("a manager creating a secret team = %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
		}
		// A visible team it creates is fine.
		createVisible := map[string]any{"data": map[string]any{"type": "teams", "attributes": map[string]any{"name": "new-visible-" + uuid.NewString()[:8], "visibility": "organization"}}}
		if rec := f.do(t, manager, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams", createVisible); rec.Code != http.StatusCreated {
			t.Errorf("a manager creating a visible team = %d, want 201.\nbody: %s", rec.Code, rec.Body.String())
		}
		// Turning the visible fixture team secret is refused for the manager, allowed for an owner.
		toSecret := map[string]any{"data": map[string]any{"type": "teams", "attributes": map[string]any{"visibility": "secret"}}}
		if rec := f.do(t, manager, http.MethodPatch, "/api/v2/teams/"+visible.ID.String(), toSecret); rec.Code != http.StatusForbidden {
			t.Errorf("a manager turning a team secret = %d, want 403.\nbody: %s", rec.Code, rec.Body.String())
		}
		var vis models.Team
		if err := f.h.db.First(&vis, "id = ?", visible.ID).Error; err != nil || !strings.EqualFold(vis.Visibility, "organization") {
			t.Errorf("the visible team changed visibility to %q", vis.Visibility)
		}
		// An owner may turn it secret, and back, since an owner sees every secret team.
		if rec := f.do(t, f.h.token, http.MethodPatch, "/api/v2/teams/"+visible.ID.String(), toSecret); rec.Code != http.StatusOK {
			t.Errorf("an owner turning a team secret = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
		toVisible := map[string]any{"data": map[string]any{"type": "teams", "attributes": map[string]any{"visibility": "organization"}}}
		if rec := f.do(t, f.h.token, http.MethodPatch, "/api/v2/teams/"+visible.ID.String(), toVisible); rec.Code != http.StatusOK {
			t.Fatalf("restoring the visible team = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})

	// A secret team answers as a team that does not exist.
	t.Run("a hidden team answers as a missing one", func(t *testing.T) {
		token := outsiders["a member of another team"]
		hidden := f.do(t, token, http.MethodGet, "/api/v2/teams/"+secret.ID.String(), nil)
		missing := f.do(t, token, http.MethodGet, "/api/v2/teams/"+uuid.NewString(), nil)
		if hidden.Code != missing.Code || hidden.Body.String() != missing.Body.String() {
			t.Errorf("hidden = %d %s, missing = %d %s; want the same answer", hidden.Code, hidden.Body.String(), missing.Code, missing.Body.String())
		}
	})

	// On every route that names a team by its id, also for a caller who manages teams and for a
	// team's own token.
	teamRoutes := []struct {
		method, suffix string
		body           any
	}{
		{http.MethodGet, "", nil},
		{http.MethodPatch, "", patch},
		{http.MethodDelete, "", nil},
		{http.MethodGet, "/relationships/organization-memberships", nil},
		{http.MethodPost, "/relationships/organization-memberships", map[string]any{"data": []map[string]any{}}},
		{http.MethodDelete, "/relationships/organization-memberships", map[string]any{"data": []map[string]any{}}},
		{http.MethodPost, "/relationships/users", member},
		{http.MethodDelete, "/relationships/users", member},
		{http.MethodGet, "/authentication-token", nil},
		{http.MethodPost, "/authentication-token", nil},
		{http.MethodDelete, "/authentication-token", nil},
		{http.MethodGet, "/notification-configurations", nil},
		{http.MethodPost, "/notification-configurations", map[string]any{"data": map[string]any{"type": "notification-configurations", "attributes": map[string]any{"name": "n", "destination-type": "generic", "url": "https://example.test/hook"}}}},
	}
	sameAnswer := func(t *testing.T, callers map[string]string) {
		t.Helper()
		for _, route := range teamRoutes {
			for name, token := range callers {
				hidden := f.do(t, token, route.method, "/api/v2/teams/"+secret.ID.String()+route.suffix, route.body)
				missing := f.do(t, token, route.method, "/api/v2/teams/"+uuid.NewString()+route.suffix, route.body)
				if hidden.Code != http.StatusNotFound || hidden.Code != missing.Code || hidden.Body.String() != missing.Body.String() {
					t.Errorf("%s, %s /teams/:id%s: hidden = %d %s, missing = %d %s; want the same 404",
						name, route.method, route.suffix, hidden.Code, hidden.Body.String(), missing.Code, missing.Body.String())
				}
			}
		}
	}
	callers := map[string]string{
		"a member":                  outsiders["a member of another team"],
		"a team manager":            outsiders["a member who manages teams"],
		"the token of another team": outsiders["the token of another team"],
	}
	t.Run("a hidden team answers as a missing one on every team route", func(t *testing.T) {
		sameAnswer(t, callers)
	})

	// An organization that turns user tokens off refuses them, and that refusal says no more about
	// a team than the answer for one that does not exist.
	t.Run("a hidden team answers as a missing one where user tokens are off", func(t *testing.T) {
		f.setOrg(t, "user_tokens_enabled", false)
		defer f.setOrg(t, "user_tokens_enabled", true)
		sameAnswer(t, map[string]string{"a member": callers["a member"], "a team manager": callers["a team manager"]})
	})

	// Giving a team access to a workspace or a project: a team of another organization is answered
	// as one that does not exist, and a caller who may not grant access learns nothing about the team.
	t.Run("a team access grant answers another organization's team as a missing one", func(t *testing.T) {
		s := uuid.NewString()[:8]
		elsewhere := models.Organization{ID: uuid.New(), Name: "vis-elsewhere-" + s}
		foreign := models.Team{ID: uuid.New(), OrganizationID: elsewhere.ID, Name: "vis-foreign-" + s, Visibility: "organization"}
		t.Cleanup(func() {
			f.h.db.Where("id = ?", foreign.ID).Delete(&models.Team{})
			f.h.db.Where("id = ?", elsewhere.ID).Delete(&models.Organization{})
		})
		for _, row := range []any{&elsewhere, &foreign} {
			if err := f.h.db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
		grant := func(kind, parent, parentType, parentID, team string) map[string]any {
			return map[string]any{"data": map[string]any{
				"type": kind, "attributes": map[string]any{"access": "read"},
				"relationships": map[string]any{
					"team": map[string]any{"data": map[string]any{"type": "teams", "id": team}},
					parent: map[string]any{"data": map[string]any{"type": parentType, "id": parentID}},
				},
			}}
		}
		routes := []struct {
			path string
			body func(team string) map[string]any
		}{
			{"/api/v2/team-workspaces", func(team string) map[string]any {
				return grant("team-workspaces", "workspace", "workspaces", f.wsInP.ID, team)
			}},
			{"/api/v2/team-projects", func(team string) map[string]any {
				return grant("team-projects", "project", "projects", f.project.ID.String(), team)
			}},
		}
		for _, route := range routes {
			// An owner, who may grant access.
			other := f.do(t, f.h.token, http.MethodPost, route.path, route.body(foreign.ID.String()))
			missing := f.do(t, f.h.token, http.MethodPost, route.path, route.body(uuid.NewString()))
			if other.Code != http.StatusNotFound || other.Code != missing.Code || other.Body.String() != missing.Body.String() {
				t.Errorf("an owner, POST %s: another organization's team = %d %s, a missing one = %d %s; want the same 404",
					route.path, other.Code, other.Body.String(), missing.Code, missing.Body.String())
			}
			// A caller who may not grant access gets the same refusal whatever team is named: a member
			// without team management, and a team manager who does not administer the workspace or project.
			for name, token := range map[string]string{
				"a member":       outsiders["a member of another team"],
				"a team manager": outsiders["a member who manages teams"],
			} {
				existing := f.do(t, token, http.MethodPost, route.path, route.body(visible.ID.String()))
				other = f.do(t, token, http.MethodPost, route.path, route.body(foreign.ID.String()))
				missing = f.do(t, token, http.MethodPost, route.path, route.body(uuid.NewString()))
				if existing.Code != http.StatusForbidden || existing.Body.String() != missing.Body.String() || other.Body.String() != missing.Body.String() {
					t.Errorf("%s, POST %s: a team = %d %s, another organization's = %d %s, a missing one = %d %s; want the same 403",
						name, route.path, existing.Code, existing.Body.String(), other.Code, other.Body.String(), missing.Code, missing.Body.String())
				}
			}
		}
	})

	// A token whose scope does not allow writing is refused for that, for a team that exists and
	// for one that does not.
	t.Run("a read-only token is refused for its scope on a team and on a missing one", func(t *testing.T) {
		readOnly := f.scopedKey(t, "org:"+f.org.ID.String()+":read")
		for _, route := range teamRoutes {
			if route.method == http.MethodGet {
				continue
			}
			existing := f.do(t, readOnly, route.method, "/api/v2/teams/"+secret.ID.String()+route.suffix, route.body)
			missing := f.do(t, readOnly, route.method, "/api/v2/teams/"+uuid.NewString()+route.suffix, route.body)
			if existing.Code != http.StatusForbidden || existing.Code != missing.Code || existing.Body.String() != missing.Body.String() {
				t.Errorf("%s /teams/:id%s: existing = %d %s, missing = %d %s; want the same 403",
					route.method, route.suffix, existing.Code, existing.Body.String(), missing.Code, missing.Body.String())
			}
		}
	})
}
