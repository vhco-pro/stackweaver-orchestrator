// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A key scoped to a team: a team of an organization the user is not in is answered as a team that
// does not exist.
//
//	go test -tags integration ./internal/services/apikey/ -run TestCreateAPIKey_TeamScope

//go:build integration

package apikey

import (
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestCreateAPIKey_TeamScopeOfAnotherOrganizationIsNotFound(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "keyteam-" + sfx}
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "keyteam-" + sfx, Visibility: "organization"}
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "keyteam-" + sfx, Email: "keyteam-" + sfx + "@test.local"}
	t.Cleanup(func() {
		db.Where("user_id = ?", outsider.ID).Delete(&models.APIKey{})
		db.Where("id = ?", team.ID).Delete(&models.Team{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id = ?", outsider.ID).Delete(&models.User{})
	})
	for _, row := range []any{org, team, outsider} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	svc := NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))

	_, _, foreign := svc.CreateAPIKey(outsider.ID, "keyteam-"+sfx, []string{"team:" + team.ID.String() + ":read"}, nil)
	_, _, missing := svc.CreateAPIKey(outsider.ID, "keyteam-"+sfx, []string{"team:" + uuid.NewString() + ":read"}, nil)
	for name, got := range map[string]error{"a team of another organization": foreign, "a team that does not exist": missing} {
		if !errors.Is(got, gorm.ErrRecordNotFound) || errors.Is(got, repository.ErrNotOrganizationMember) {
			t.Errorf("%s: error = %v, want not found and no membership refusal", name, got)
		}
	}
	var stored int64
	db.Model(&models.APIKey{}).Where("user_id = ?", outsider.ID).Count(&stored)
	if stored != 0 {
		t.Errorf("a refused key was stored (%d)", stored)
	}
}
