// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/core/models"
)

func TestTeamSSOMapping_SharedGroup(t *testing.T) {
	const provider = "shared-group-provider"

	create := func(t *testing.T, f *systemTeamsFixture, team, group string) {
		t.Helper()
		code, attrs := f.send(t, "owner", http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams",
			map[string]any{"name": team, "sso-team-id": group, "sso-provider-id": provider})
		if code != http.StatusCreated {
			t.Fatalf("creating %s in %s returned %d, want 201", team, f.org.Name, code)
		}
		f.teams[team] = &models.Team{ID: uuid.MustParse(attrs["__id"].(string))}
	}
	read := func(t *testing.T, f *systemTeamsFixture, path, team, group string) {
		t.Helper()
		code, attrs := f.send(t, "owner", http.MethodGet, path, nil)
		if code != http.StatusOK {
			t.Fatalf("reading %s returned %d, want 200", path, code)
		}
		wantAttr(t, path, attrs, "__id", f.teams[team].ID.String())
		wantAttr(t, path, attrs, "sso-team-id", group)
	}
	patch := func(t *testing.T, f *systemTeamsFixture, path, group string) {
		t.Helper()
		code, _ := f.send(t, "owner", http.MethodPatch, path, map[string]any{"sso-team-id": group})
		if code != http.StatusOK {
			t.Fatalf("updating %s returned %d, want 200", path, code)
		}
	}

	t.Run("create across organizations", func(t *testing.T) {
		a, b := ssoTeams(t), ssoTeams(t)
		group := "grp-" + a.org.Name
		create(t, a, "mapped", group)
		create(t, b, "mapped", group)
		read(t, a, a.byName("mapped"), "mapped", group)
		read(t, b, b.byID("mapped"), "mapped", group)
	})

	for _, tc := range []struct {
		name string
		path func(*systemTeamsFixture, string) string
	}{
		{"update by name across organizations", (*systemTeamsFixture).byName},
		{"update by ID across organizations", (*systemTeamsFixture).byID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := ssoTeams(t), ssoTeams(t)
			group := "grp-" + a.org.Name
			create(t, a, "mapped", group)
			create(t, b, "mapped", "previous-"+b.org.Name)
			patch(t, b, tc.path(b, "mapped"), group)
			read(t, a, a.byName("mapped"), "mapped", group)
			read(t, b, b.byID("mapped"), "mapped", group)
		})
	}

	t.Run("two teams in one organization", func(t *testing.T) {
		f := ssoTeams(t)
		group := "grp-" + f.org.Name
		create(t, f, "first", group)
		create(t, f, "second", "previous-"+f.org.Name)
		patch(t, f, f.byID("second"), group)
		read(t, f, f.byName("first"), "first", group)
		read(t, f, f.byName("second"), "second", group)

		user := f.users["dev"]
		sync := teamsync.NewService(teamsync.Config{Enabled: true}, f.db, nil, nil)
		res, err := sync.Apply(t.Context(), teamsync.SignIn{
			UserID: user.ID, IntentID: uuid.NewString(), ChangeDate: time.Now(),
			Answer: teamsync.Answer{ProviderID: provider, Authoritative: true, Groups: []string{group}},
		})
		if err != nil || res.Outcome != teamsync.OutcomeApplied {
			t.Fatalf("applying sign-in: result=%+v, error=%v", res, err)
		}
		for _, name := range []string{"first", "second"} {
			var member models.TeamMember
			if err := f.db.Take(&member, "team_id = ? AND user_id = ?", f.teams[name].ID, user.ID).Error; err != nil {
				t.Errorf("reading membership in %s after sign-in: %v", name, err)
			}
		}
	})
}
