// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A team token ends with its team, through the router the server mounts: the delete removes the
// team's keys, and a key whose team is gone does not count as a member of the organization.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestTeamDelete_EndsTheTeamsTokens(t *testing.T) {
	f := setupScopedTokens(t)
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "bots-" + uuid.NewString()[:8]}
	other := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "others-" + uuid.NewString()[:8]}
	for _, row := range []any{&team, &other, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.owner.ID}} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	teamKey, teamToken, err := f.keys.CreateTeamToken(f.owner.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the team token: %v", err)
	}
	// A key a member scoped to the team names it in its scopes, however they spell the id.
	scoped, _, err := f.keys.CreateAPIKey(f.owner.ID, "scoped-to-team", []string{" team:" + strings.ToUpper(team.ID.String()) + ":read"}, nil)
	if err != nil {
		t.Fatalf("mint a team-scoped key: %v", err)
	}
	kept, keptToken, err := f.keys.CreateTeamToken(f.owner.ID, other.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the other team's token: %v", err)
	}

	path := "/api/v2/organizations/" + f.org.Name + "/teams"
	if rec := f.do(t, teamToken, http.MethodGet, path, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET with the team token = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, f.scopedKey(t, "org:"+f.org.ID.String()+":admin"), http.MethodDelete, "/api/v2/teams/"+team.ID.String(), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete the team = %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, teamToken, http.MethodGet, path, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("GET with the deleted team's token = %d, want 401 (%s)", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, keptToken, http.MethodGet, path, nil); rec.Code != http.StatusOK {
		t.Errorf("GET with the other team's token = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var left []uuid.UUID
	if err := f.h.db.Model(&models.APIKey{}).Where("id IN ?", []uuid.UUID{teamKey.ID, scoped.ID, kept.ID}).Pluck("id", &left).Error; err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0] != kept.ID {
		t.Errorf("keys left after the team delete = %v, want only the other team's %s", left, kept.ID)
	}
}

func TestUserInOrg_RefusesATeamThatIsGone(t *testing.T) {
	f := setupScopedTokens(t)
	orgs := repository.NewOrganizationRepository(f.h.db)
	in := func(teamID uuid.UUID) bool {
		t.Helper()
		subject, ok, err := rbac.SubjectForAPIKey(&models.APIKey{
			Kind: models.APIKeyKindOrg, OrganizationID: &f.org.ID, TeamID: &teamID, IsTeamToken: true, UserID: &f.owner.ID,
		}, nil)
		if err != nil || !ok {
			t.Fatalf("SubjectForAPIKey = %v, %v", ok, err)
		}
		member, err := rbac.UserInOrg(rbac.WithSubject(t.Context(), subject), orgs, f.owner.ID, f.org.ID)
		if err != nil {
			t.Fatalf("UserInOrg: %v", err)
		}
		return member
	}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "present-" + uuid.NewString()[:8]}
	if err := f.h.db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	if !in(team.ID) {
		t.Error("a token of an existing team is not in its organization")
	}
	if in(uuid.New()) {
		t.Error("a token whose team is gone still counts as a member")
	}
}
