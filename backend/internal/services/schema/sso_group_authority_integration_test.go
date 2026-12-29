// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestSSOGroupAuthorityUpgradePreservesMembershipsAndMappings(t *testing.T) {
	db := throwaway(t)
	// This is the base of the conflict merge (base/t, schema 66).
	const base = "7113fff36900b042e8b2f8578ede337489ddb175"
	migrateRelease(t, db, base)
	wantVersion := func(want int) {
		t.Helper()
		version, inProgress, err := RecordedVersion(t.Context(), db)
		if err != nil || version != want || inProgress != want {
			t.Fatalf("recorded schema = %d, in progress = %d, error = %v; want completed schema %d", version, inProgress, err, want)
		}
	}
	wantVersion(66)
	if scalar[bool](t, db, `SELECT to_regclass('team_sso_providers') IS NOT NULL`) {
		t.Fatal("the schema 66 fixture already has the team provider table")
	}
	org := seedWorld(t, db).org
	user, team, member := uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO users (id, zitadel_subject, email, name) VALUES (?, ?, ?, ?)`,
		user, "legacy-user", "legacy-user@example.test", "Legacy User")
	mustExec(t, db, `INSERT INTO teams (id, organization_id, name, sso_team_id, allow_member_token_management) VALUES (?, ?, ?, ?, true)`,
		team, org, "legacy-team", "group-a")
	mustExec(t, db, `INSERT INTO organization_members (id, organization_id, user_id) VALUES (?, ?, ?)`,
		member, org, user)
	mustExec(t, db, `INSERT INTO team_members (team_id, user_id) VALUES (?, ?)`, team, user)

	checkMembership := func() {
		t.Helper()
		if !scalar[bool](t, db, `SELECT EXISTS (SELECT 1 FROM teams t
			JOIN team_members tm ON tm.team_id = t.id
			JOIN organization_members om ON om.organization_id = t.organization_id AND om.user_id = tm.user_id
			LEFT JOIN organization_member_sources src ON src.organization_member_id = om.id
			WHERE t.id = ? AND t.sso_team_id = 'group-a' AND tm.user_id = ? AND om.id = ?
			AND src.organization_member_id IS NULL)`, team, user, member) {
			t.Fatal("the legacy team mapping and manual memberships did not survive")
		}
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	wantVersion(baseVersion)
	checkMembership()

	sso := repository.NewSSOGroupRepository(db)
	if err := sso.SetTeamProvider(team, "provider-a"); err != nil {
		t.Fatal(err)
	}
	fence := models.SSOGroupFence{
		UserID: user, ProviderID: "provider-a",
		AppliedChangeDate: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), AppliedIntentID: "intent-a",
	}
	if advanced, err := sso.AdvanceFence(fence); err != nil || !advanced {
		t.Fatalf("seeding fence: advanced=%t, error=%v", advanced, err)
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	wantVersion(baseVersion)
	checkMembership()
	providers, err := sso.TeamProviders([]uuid.UUID{team})
	if err != nil || providers[team] != fence.ProviderID {
		t.Fatalf("provider after restart = %q, error=%v", providers[team], err)
	}
	if found, err := sso.LockFence(fence); err != nil || !found {
		t.Fatalf("fence after restart: found=%t, error=%v", found, err)
	}
}
