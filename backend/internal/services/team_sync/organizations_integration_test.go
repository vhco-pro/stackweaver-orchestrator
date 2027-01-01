// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package team_sync

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

const sharedGroup = "engineering"

func (r *rig) organizationsWithSharedGroup() (a, b models.Organization, teamA, teamB models.Team) {
	r.t.Helper()
	a, b = r.org(), r.org()
	teamA = r.team(a, "this-organization", sharedGroup, p1)
	teamB = r.team(b, "other-organization", sharedGroup, p1)
	return a, b, teamA, teamB
}

func TestApply_SharedGroupAcrossOrganizations(t *testing.T) {
	r := newRig(t)
	a, b, teamA, teamB := r.organizationsWithSharedGroup()
	user := r.user()

	r.wantOutcome(r.svc(Config{Enabled: true}), r.signIn(user, p1, sharedGroup), OutcomeApplied)
	r.wantTeams(user, []models.Team{teamA, teamB}, nil)
	r.wantOrg(user, a, "sso")
	r.wantOrg(user, b, "sso")
}

func TestApply_GroupOrganizationLimit(t *testing.T) {
	for _, tc := range []struct {
		name, listedProvider string
	}{
		{"answering provider listed for A", p1},
		{"only another provider listed", p2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			a, b, teamA, teamB := r.organizationsWithSharedGroup()
			otherTeam := r.team(a, "another-provider", sharedGroup, p2)

			t.Setenv("ENABLE_OIDC_TEAM_SYNC", "true")
			t.Setenv("OIDC_REMOVE_FROM_NON_SSO_TEAMS", "true")
			t.Setenv("OIDC_GROUP_ORGANIZATIONS", tc.listedProvider+"="+a.ID.String())
			cfg, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			svc := r.svc(cfg)

			add := r.user()
			remove := r.user()
			teamless := r.user()
			other := r.user()
			r.member(a, remove, p1)
			r.member(b, remove, p1)
			r.join(remove, teamA, teamB)

			// A's membership can be cleaned up even though a different provider created it.
			r.member(a, teamless, p2)
			r.member(b, teamless, p1)
			r.member(a, other, p2)
			r.join(other, otherTeam)

			// These answers leave the rows in B unchanged, and do the same in A when
			// the answering provider is absent. Read committed rows and their provenance.
			for _, step := range []struct {
				user   models.User
				groups []string
			}{
				{add, []string{sharedGroup}},
				{remove, nil},
				{teamless, nil},
				{other, nil},
			} {
				beforeA := r.membershipRows(step.user, a)
				beforeB := r.membershipRows(step.user, b)
				r.wantOutcome(svc, r.signIn(step.user, p1, step.groups...), OutcomeApplied)
				if after := r.membershipRows(step.user, b); !slices.Equal(beforeB, after) {
					t.Errorf("membership rows in B changed for %s: before %v, after %v", step.user.ID, beforeB, after)
				}
				if tc.listedProvider != p1 || step.user.ID == other.ID {
					if after := r.membershipRows(step.user, a); !slices.Equal(beforeA, after) {
						t.Errorf("membership rows in A changed for %s: before %v, after %v", step.user.ID, beforeA, after)
					}
				}
			}

			if tc.listedProvider == p1 {
				r.wantTeams(add, []models.Team{teamA}, []models.Team{otherTeam, teamB})
				r.wantOrg(add, a, "sso")
				r.wantTeams(remove, []models.Team{teamB}, []models.Team{teamA})
				r.wantOrg(remove, a, "")
				r.wantOrg(teamless, a, "")
			}
		})
	}
}

// A team that names no provider follows the sole login provider, and only in a listed organization.
func TestApply_GroupOrganizationLimitWithSoleProvider(t *testing.T) {
	r := newRig(t)
	r.providers.ids = []string{p1}
	a, b := r.org(), r.org()
	teamA := r.team(a, "this-organization", sharedGroup, "")
	teamB := r.team(b, "other-organization", sharedGroup, "")
	add, remove := r.user(), r.user()
	r.member(a, remove, p1)
	r.member(b, remove, p1)
	r.join(remove, teamA, teamB)

	// With only another provider listed, neither organization has a candidate team, so the login
	// provider list is not read either.
	cfg := followSole
	cfg.GroupOrganizations = map[string][]uuid.UUID{p2: {a.ID}}
	unlisted := r.svc(cfg)
	r.wantOutcome(unlisted, r.signIn(add, p1, sharedGroup), OutcomeApplied)
	r.wantOutcome(unlisted, r.signIn(remove, p1), OutcomeApplied)
	r.wantTeams(add, nil, []models.Team{teamA, teamB})
	r.wantTeams(remove, []models.Team{teamA, teamB}, nil)
	if len(r.providers.asked) != 0 {
		t.Errorf("the provider list was read for %v, want no read without a candidate team", r.providers.asked)
	}

	cfg.GroupOrganizations = map[string][]uuid.UUID{p1: {a.ID}}
	listed := r.svc(cfg)
	beforeAdd, beforeRemove := r.membershipRows(add, b), r.membershipRows(remove, b)
	r.wantOutcome(listed, r.signIn(add, p1, sharedGroup), OutcomeApplied)
	r.wantOutcome(listed, r.signIn(remove, p1), OutcomeApplied)
	r.wantTeams(add, []models.Team{teamA}, []models.Team{teamB})
	r.wantOrg(add, a, "sso")
	r.wantTeams(remove, []models.Team{teamB}, []models.Team{teamA})
	r.wantOrg(remove, a, "")
	if after := r.membershipRows(add, b); !slices.Equal(beforeAdd, after) {
		t.Errorf("the addition changed rows in B: before %v, after %v", beforeAdd, after)
	}
	if after := r.membershipRows(remove, b); !slices.Equal(beforeRemove, after) {
		t.Errorf("the removal changed rows in B: before %v, after %v", beforeRemove, after)
	}
}

func (r *rig) membershipRows(user models.User, org models.Organization) []string {
	r.t.Helper()
	var rows []string
	if err := r.check.Raw(`SELECT to_jsonb(m)::text
		FROM team_members m JOIN teams t ON t.id = m.team_id
		WHERE m.user_id = ? AND t.organization_id = ?
		UNION ALL
		SELECT jsonb_build_array(om, src)::text
		FROM organization_members om
		LEFT JOIN organization_member_sources src ON src.organization_member_id = om.id
		WHERE om.user_id = ? AND om.organization_id = ?
		ORDER BY 1`, user.ID, org.ID, user.ID, org.ID).Scan(&rows).Error; err != nil {
		r.t.Fatalf("reading membership rows for %s in %s: %v", user.ID, org.ID, err)
	}
	return rows
}
