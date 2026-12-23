// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package team_sync

import (
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The owners team is managed by hand: a group stored on it neither adds an owner nor removes one,
// while another team of the same organization follows the groups.
func TestSyncUserTeams_LeavesTheOwnersTeamAlone(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	ownersGroup, devsGroup := "grp-owners-"+sfx, "grp-devs-"+sfx
	org := models.Organization{ID: uuid.New(), Name: "teamsync-" + sfx}
	owners := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners", SSOTeamID: &ownersGroup}
	devs := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "devs", SSOTeamID: &devsGroup}
	joiner := models.User{ID: uuid.New(), ZitadelSubject: "teamsync-joiner-" + sfx, Email: "teamsync-joiner-" + sfx + "@test.local"}
	owner := models.User{ID: uuid.New(), ZitadelSubject: "teamsync-owner-" + sfx, Email: "teamsync-owner-" + sfx + "@test.local"}
	t.Cleanup(func() {
		teams := []uuid.UUID{owners.ID, devs.ID}
		db.Where("team_id IN ?", teams).Delete(&models.TeamMember{})
		db.Where("id IN ?", teams).Delete(&models.Team{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{joiner.ID, owner.ID}).Delete(&models.User{})
	})
	for _, row := range []any{&org, &owners, &devs, &joiner, &owner, &models.TeamMember{TeamID: owners.ID, UserID: owner.ID}} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	teams := repository.NewTeamRepository(db)
	svc := NewService(Config{Enabled: true, RemoveFromNonSSOTeams: true}, teams, repository.NewOrganizationRepository(db))

	for _, sync := range []struct {
		user   uuid.UUID
		groups []string
	}{
		{joiner.ID, []string{ownersGroup}},
		{owner.ID, []string{devsGroup}},
	} {
		if err := svc.SyncUserTeams(t.Context(), sync.user, sync.groups); err != nil {
			t.Fatal(err)
		}
	}

	for _, want := range []struct {
		what   string
		team   uuid.UUID
		user   uuid.UUID
		member bool
	}{
		{"the joiner is not an owner", owners.ID, joiner.ID, false},
		{"the owner stays an owner", owners.ID, owner.ID, true},
		{"the owner joined devs", devs.ID, owner.ID, true},
	} {
		got, err := teams.IsMember(want.team, want.user)
		if err != nil {
			t.Fatal(err)
		}
		if got != want.member {
			t.Errorf("%s: membership = %v, want %v", want.what, got, want.member)
		}
	}
	var joined int64
	if err := db.Model(&models.OrganizationMember{}).Where("organization_id = ? AND user_id = ?", org.ID, joiner.ID).Count(&joined).Error; err != nil {
		t.Fatal(err)
	}
	if joined != 0 {
		t.Error("the joiner became an organization member through the owners team")
	}
}
