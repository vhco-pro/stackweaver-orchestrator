// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration test: removing team members by organization-membership id must not act on a
// membership of another organization. The add path already rejects a foreign membership id; the
// remove path now skips it, so a cross-organization membership id cannot drive a removal from a
// team of this organization.

//go:build integration
// +build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// otherMemRow fills m with the organization and user and returns it, so it can be built inline in
// the seed slice after orgA and the user exist.
func otherMemRow(orgID, userID uuid.UUID, m *models.OrganizationMember) *models.OrganizationMember {
	m.OrganizationID, m.UserID = orgID, userID
	return m
}

func TestRemoveOrganizationMemberships_IgnoresForeignOrgMembershipID(t *testing.T) {
	db := setupAuthzTestDB(t)
	s := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "midx-a-" + s}
	orgB := &models.Organization{ID: uuid.New(), Name: "midx-b-" + s}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "midx-own-" + s, Email: "midx-own-" + s + "@test.local"}
	// dual belongs to both organizations and to orgA's dev team.
	dual := &models.User{ID: uuid.New(), ZitadelSubject: "midx-dual-" + s, Email: "midx-dual-" + s + "@test.local"}
	// other is a plain orgA member on the dev team, used to prove a mixed batch still removes the
	// valid entry.
	other := &models.User{ID: uuid.New(), ZitadelSubject: "midx-other-" + s, Email: "midx-other-" + s + "@test.local"}
	otherMem := &models.OrganizationMember{ID: uuid.New(), OrganizationID: uuid.Nil, UserID: uuid.Nil}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: models.TeamNameOwners}
	devTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "midx-dev-" + s}
	memA := &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: dual.ID}
	memB := &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: dual.ID}
	for _, row := range []any{
		orgA, orgB, owner, dual, ownersTeam, devTeam,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
		memA, memB,
		&models.TeamMember{ID: uuid.New(), TeamID: devTeam.ID, UserID: dual.ID},
		other,
		otherMemRow(orgA.ID, other.ID, otherMem),
		&models.TeamMember{ID: uuid.New(), TeamID: devTeam.ID, UserID: other.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		db.Where("team_id IN ?", []uuid.UUID{ownersTeam.ID, devTeam.ID}).Delete(&models.TeamMember{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{ownersTeam.ID, devTeam.ID}).Delete(&models.Team{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, dual.ID, other.ID}).Delete(&models.User{})
	})

	teamRepo := repository.NewTeamRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	userRepo := repository.NewUserRepository(db)
	h := NewTeamMemberHandlerV2(teamRepo, orgRepo, auth.NewService(userRepo),
		rbac.NewServiceWithTeams(orgRepo, teamRepo, repository.NewProjectRepository(db)))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(testUserAuth())
	router.DELETE("/api/v2/teams/:id/relationships/organization-memberships", h.RemoveOrganizationMemberships)
	path := "/api/v2/teams/" + devTeam.ID.String() + "/relationships/organization-memberships"

	inTeam := func() bool {
		ok, err := teamRepo.IsMember(devTeam.ID, dual.ID)
		if err != nil {
			t.Fatalf("IsMember: %v", err)
		}
		return ok
	}

	// The orgB membership id must not drive a removal from orgA's team.
	if rec := authzRequest(t, router, http.MethodDelete, path, owner.ID, membershipPayload(memB.ID)); rec.Code != http.StatusNoContent {
		t.Fatalf("remove by foreign-org membership id = %d, want 204 (ignored).\nbody: %s", rec.Code, rec.Body.String())
	}
	if !inTeam() {
		t.Fatalf("a foreign-organization membership id removed the user from the team")
	}

	// The orgA membership id removes them, so the endpoint still works within its own organization.
	if rec := authzRequest(t, router, http.MethodDelete, path, owner.ID, membershipPayload(memA.ID)); rec.Code != http.StatusNoContent {
		t.Fatalf("remove by own-org membership id = %d, want 204.\nbody: %s", rec.Code, rec.Body.String())
	}
	if inTeam() {
		t.Fatalf("the own-organization membership id did not remove the user")
	}

	// A mixed batch - a foreign-org id, a missing id, and a valid id of another team member - must
	// remove only the valid member, not abandon the batch at the foreign or missing entry.
	otherInTeam := func() bool {
		ok, err := teamRepo.IsMember(devTeam.ID, other.ID)
		if err != nil {
			t.Fatalf("IsMember(other): %v", err)
		}
		return ok
	}
	batch := map[string]any{"data": []map[string]string{
		{"type": "organization-memberships", "id": memB.ID.String()},
		{"type": "organization-memberships", "id": uuid.NewString()},
		{"type": "organization-memberships", "id": otherMem.ID.String()},
	}}
	if rec := authzRequest(t, router, http.MethodDelete, path, owner.ID, batch); rec.Code != http.StatusNoContent {
		t.Fatalf("mixed batch = %d, want 204.\nbody: %s", rec.Code, rec.Body.String())
	}
	if otherInTeam() {
		t.Errorf("the valid member was not removed in a mixed batch (batch abandoned early)")
	}
}

// Adding a batch in which one membership or address is gone adds nobody.
func TestAddTeamMembers_StaleEntryAddsNobody(t *testing.T) {
	db := setupAuthzTestDB(t)
	s := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "madd-" + s}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "madd-own-" + s, Email: "madd-own-" + s + "@test.local"}
	user := &models.User{ID: uuid.New(), ZitadelSubject: "madd-user-" + s, Email: "madd-user-" + s + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: models.TeamNameOwners}
	dev := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "madd-dev-" + s}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID}
	t.Cleanup(func() {
		db.Where("team_id IN ?", []uuid.UUID{owners.ID, dev.ID}).Delete(&models.TeamMember{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{owners.ID, dev.ID}).Delete(&models.Team{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, user.ID}).Delete(&models.User{})
	})
	for _, row := range []any{
		org, owner, user, owners, dev, member,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	teamRepo, orgRepo := repository.NewTeamRepository(db), repository.NewOrganizationRepository(db)
	h := NewTeamMemberHandlerV2(teamRepo, orgRepo, auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, teamRepo, repository.NewProjectRepository(db)))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(testUserAuth())
	router.POST("/api/v2/teams/:id/relationships/organization-memberships", h.AddOrganizationMemberships)
	router.POST("/api/v2/teams/:id/relationships/users", h.AddUsers)

	for _, tc := range []struct {
		kind, valid, gone string
		refused           int
	}{
		{"organization-memberships", member.ID.String(), uuid.NewString(), http.StatusNotFound},
		{"users", user.Email, "gone-" + s + "@test.local", http.StatusUnprocessableEntity},
	} {
		path := "/api/v2/teams/" + dev.ID.String() + "/relationships/" + tc.kind
		batch := func(ids ...string) map[string]any {
			var data []map[string]string
			for _, id := range ids {
				data = append(data, map[string]string{"type": tc.kind, "id": id})
			}
			return map[string]any{"data": data}
		}
		if rec := authzRequest(t, router, http.MethodPost, path, owner.ID, batch(tc.valid, tc.gone)); rec.Code != tc.refused {
			t.Errorf("%s: a batch with a stale entry = %d, want %d: %s", tc.kind, rec.Code, tc.refused, rec.Body.String())
		}
		if in, err := teamRepo.IsMember(dev.ID, user.ID); err != nil || in {
			t.Errorf("%s: the refused batch added a member (%v, err %v)", tc.kind, in, err)
		}
		if rec := authzRequest(t, router, http.MethodPost, path, owner.ID, batch(tc.valid)); rec.Code != http.StatusNoContent {
			t.Errorf("%s: the valid entry alone = %d, want 204", tc.kind, rec.Code)
		}
		db.Where("team_id = ?", dev.ID).Delete(&models.TeamMember{})
	}
}
