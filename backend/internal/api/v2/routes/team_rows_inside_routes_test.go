// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What belongs to a secret team and is named by its own id, the team's access to a workspace or a
// project and its notification configuration, does not exist to a member of the organization who
// does not see the team: every route answers it as it answers an id that names nothing, through
// the router the server mounts. The team's own token keeps reading its rows.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestTeamRows_DoNotExistToWhoDoesNotSeeTheTeam(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	secret := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "rows-secret-" + s, Visibility: "secret"}
	visible := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "rows-open-" + s, Visibility: "organization"}
	read := "read"
	wsAccess := models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: secret.ID, WorkspaceID: f.wsInP.ID, Access: &read}
	pjAccess := models.TeamProjectAccess{ID: uuid.New(), TeamID: secret.ID, ProjectID: f.project.ID, Access: &read}
	config := func(team uuid.UUID) models.NotificationConfiguration {
		return models.NotificationConfiguration{
			ID: "nc-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], TeamID: &team, Name: "rows-" + uuid.NewString()[:8],
			Destination: "generic", URL: "https://example.test/hook", Enabled: true,
		}
	}
	secretConfig, visibleConfig := config(secret.ID), config(visible.ID)
	t.Cleanup(func() {
		f.h.db.Where("id IN ?", []string{secretConfig.ID, visibleConfig.ID}).Delete(&models.NotificationConfiguration{})
		f.h.db.Where("id = ?", wsAccess.ID).Delete(&models.TeamWorkspaceAccess{})
		f.h.db.Where("id = ?", pjAccess.ID).Delete(&models.TeamProjectAccess{})
	})
	for _, row := range []any{&secret, &visible, &wsAccess, &pjAccess, &secretConfig, &visibleConfig} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, teamToken, err := f.keys.CreateTeamToken(f.owner.ID, secret.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the secret team's token: %v", err)
	}

	missingConfig := func() string { return "nc-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16] }
	accessPatch := func(kind string) map[string]any {
		return map[string]any{"data": map[string]any{"type": kind, "attributes": map[string]any{"access": "admin"}}}
	}
	configPatch := map[string]any{"data": map[string]any{"type": "notification-configurations", "attributes": map[string]any{"name": "changed"}}}
	// Each names one thing of the secret team by its id; at is the route for a given id.
	rows := []struct {
		name    string
		at      func(id string) string
		id      string
		missing func() string
		patch   map[string]any
		verify  bool
	}{
		{"its workspace access", func(id string) string { return "/api/v2/team-workspaces/" + id }, wsAccess.ID.String(), uuid.NewString, accessPatch("team-workspaces"), false},
		{"its workspace access under the workspace", func(id string) string {
			return "/api/v2/workspaces/" + f.wsInP.ID + "/relationships/team-access/" + id
		}, wsAccess.ID.String(), uuid.NewString, accessPatch("team-workspaces"), false},
		{"its project access", func(id string) string { return "/api/v2/team-projects/" + id }, pjAccess.ID.String(), uuid.NewString, accessPatch("team-projects"), false},
		{"its project access under the project", func(id string) string {
			return "/api/v2/projects/" + f.project.ID.String() + "/relationships/team-access/" + id
		}, pjAccess.ID.String(), uuid.NewString, accessPatch("team-projects"), false},
		{"its notification configuration", func(id string) string { return "/api/v2/notification-configurations/" + id }, secretConfig.ID, missingConfig, configPatch, true},
	}
	type call struct {
		method, suffix string
		body           any
	}
	calls := func(patch map[string]any, verify bool) []call {
		list := []call{{http.MethodGet, "", nil}, {http.MethodPatch, "", patch}, {http.MethodDelete, "", nil}}
		if verify {
			list = append(list, call{http.MethodPost, "/actions/verify", nil})
		}
		return list
	}
	sameAnswer := func(t *testing.T, callers map[string]string, want int) {
		t.Helper()
		for _, row := range rows {
			for _, c := range calls(row.patch, row.verify) {
				for name, token := range callers {
					hidden := f.do(t, token, c.method, row.at(row.id)+c.suffix, c.body)
					missing := f.do(t, token, c.method, row.at(row.missing())+c.suffix, c.body)
					if hidden.Code != want || hidden.Code != missing.Code || hidden.Body.String() != missing.Body.String() {
						t.Errorf("%s, %s %s%s: the team's = %d %s, a missing one = %d %s; want the same %d",
							name, c.method, row.name, c.suffix, hidden.Code, hidden.Body.String(), missing.Code, missing.Body.String(), want)
					}
				}
			}
		}
	}
	members := map[string]string{
		"a member":       f.memberToken(t, models.TeamOrganizationAccess{}),
		"a team manager": f.memberToken(t, models.TeamOrganizationAccess{ManageTeams: true, ManageMembership: true}),
	}

	t.Run("to a member who does not see the team", func(t *testing.T) {
		sameAnswer(t, members, http.StatusNotFound)
	})
	t.Run("where user tokens are off", func(t *testing.T) {
		f.setOrg(t, "user_tokens_enabled", false)
		defer f.setOrg(t, "user_tokens_enabled", true)
		sameAnswer(t, members, http.StatusNotFound)
	})
	// The policy alone, on a configuration the member does read: with user tokens on it is theirs to
	// read, with them off it answers as an id that names nothing.
	t.Run("a refused token learns nothing about a configuration it could read", func(t *testing.T) {
		member := members["a member"]
		path := "/api/v2/notification-configurations/" + visibleConfig.ID
		if rec := f.do(t, member, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Fatalf("a member reading a visible team's configuration = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
		f.setOrg(t, "user_tokens_enabled", false)
		defer f.setOrg(t, "user_tokens_enabled", true)
		refused := f.do(t, member, http.MethodGet, path, nil)
		missing := f.do(t, member, http.MethodGet, "/api/v2/notification-configurations/"+missingConfig(), nil)
		if refused.Code != http.StatusNotFound || refused.Body.String() != missing.Body.String() {
			t.Errorf("with user tokens off: the configuration = %d %s, a missing one = %d %s; want the same 404",
				refused.Code, refused.Body.String(), missing.Code, missing.Body.String())
		}
		// An owner's user token is exempt from the policy and keeps reading it.
		if rec := f.do(t, f.h.token, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Errorf("an owner with user tokens off = %d, want 200.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("a read-only token is refused for its scope either way", func(t *testing.T) {
		readOnly := f.scopedKey(t, "org:"+f.org.ID.String()+":read")
		for _, row := range rows {
			for _, c := range calls(row.patch, row.verify) {
				if c.method == http.MethodGet {
					continue
				}
				existing := f.do(t, readOnly, c.method, row.at(row.id)+c.suffix, c.body)
				missing := f.do(t, readOnly, c.method, row.at(row.missing())+c.suffix, c.body)
				if existing.Code != http.StatusForbidden || existing.Code != missing.Code || existing.Body.String() != missing.Body.String() {
					t.Errorf("%s %s%s: the team's = %d %s, a missing one = %d %s; want the same 403",
						c.method, row.name, c.suffix, existing.Code, existing.Body.String(), missing.Code, missing.Body.String())
				}
			}
		}
	})
	t.Run("nothing was changed", func(t *testing.T) {
		var ws models.TeamWorkspaceAccess
		var pj models.TeamProjectAccess
		var nc models.NotificationConfiguration
		if err := f.h.db.First(&ws, "id = ?", wsAccess.ID).Error; err != nil || ws.Access == nil || *ws.Access != "read" {
			t.Errorf("the workspace access is %v (%v), want read", ws.Access, err)
		}
		if err := f.h.db.First(&pj, "id = ?", pjAccess.ID).Error; err != nil || pj.Access == nil || *pj.Access != "read" {
			t.Errorf("the project access is %v (%v), want read", pj.Access, err)
		}
		if err := f.h.db.First(&nc, "id = ?", secretConfig.ID).Error; err != nil || nc.Name != secretConfig.Name {
			t.Errorf("the notification configuration is %q (%v), want %q", nc.Name, err, secretConfig.Name)
		}
	})
	t.Run("the team's own token reads its rows", func(t *testing.T) {
		for _, row := range rows {
			if rec := f.do(t, teamToken, http.MethodGet, row.at(row.id), nil); rec.Code != http.StatusOK {
				t.Errorf("the team's token, GET %s = %d, want 200.\nbody: %s", row.name, rec.Code, rec.Body.String())
			}
		}
	})
	// A key scoped to a project acts within that project. A team's notification settings are no
	// part of a project, so such a key reads none, also of a team every member sees.
	t.Run("a project key reads no team's notification configuration", func(t *testing.T) {
		key := f.scopedKey(t, "project:"+f.project.ID.String()+":read")
		existing := f.do(t, key, http.MethodGet, "/api/v2/notification-configurations/"+visibleConfig.ID, nil)
		missing := f.do(t, key, http.MethodGet, "/api/v2/notification-configurations/"+missingConfig(), nil)
		if existing.Code != http.StatusNotFound || existing.Code != missing.Code || existing.Body.String() != missing.Body.String() {
			t.Errorf("a visible team's configuration = %d %s, a missing one = %d %s; want the same 404",
				existing.Code, existing.Body.String(), missing.Code, missing.Body.String())
		}
		if rec := f.do(t, key, http.MethodGet, "/api/v2/teams/"+visible.ID.String()+"/notification-configurations", nil); rec.Code != http.StatusNotFound {
			t.Errorf("the team's list of configurations = %d, want 404.\nbody: %s", rec.Code, rec.Body.String())
		}
	})
}
