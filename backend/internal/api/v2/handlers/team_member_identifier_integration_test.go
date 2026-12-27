// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestTeamMemberEmailIdentifier(t *testing.T) {
	db := setupAuthzTestDB(t)
	suffix := uuid.NewString()
	org := models.Organization{ID: uuid.New(), Name: "team-email-" + suffix}
	owner := models.User{ID: uuid.New(), ZitadelSubject: suffix, Email: "owner-" + suffix + "@test.local"}
	outsider := models.User{ID: uuid.New(), ZitadelSubject: "outside-" + suffix, Email: "outside-" + suffix + "@test.local"}
	owners := models.Team{OrganizationID: org.ID, Name: models.TeamNameOwners}
	team := models.Team{OrganizationID: org.ID, Name: "development"}
	create := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	create(&org)
	create(&owner)
	create(&outsider)
	create(&owners)
	create(&team)
	create(&models.OrganizationMember{OrganizationID: org.ID, UserID: owner.ID})
	create(&models.TeamMember{TeamID: owners.ID, UserID: owner.ID})
	teamRepo := repository.NewTeamRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	userRepo := repository.NewUserRepository(db)
	h := NewTeamMemberHandlerV2(teamRepo, orgRepo, auth.NewService(userRepo),
		rbac.NewServiceWithTeams(orgRepo, teamRepo, repository.NewProjectRepository(db)))
	router := gin.New()
	router.Use(testUserAuth())
	path := "/api/v2/teams/:id/relationships/users"
	router.POST(path, h.AddUsers)
	router.DELETE(path, h.RemoveUsers)
	requestPath := strings.Replace(path, ":id", team.ID.String(), 1)
	check := func(t *testing.T, method, email string, status int, otherEmails ...string) string {
		t.Helper()
		refs := []map[string]string{{"type": "users", "id": email}}
		for _, address := range otherEmails {
			refs = append(refs, map[string]string{"type": "users", "id": address})
		}
		payload := map[string]any{"data": refs}
		rec := authzRequest(t, router, method, requestPath, owner.ID, payload)
		if rec.Code != status {
			t.Fatalf("%s = %d, want %d: %s", method, rec.Code, status, rec.Body)
		}
		return rec.Body.String()
	}
	assertAssignment := func(t *testing.T, user uuid.UUID, want bool) {
		t.Helper()
		got, err := teamRepo.IsMember(team.ID, user)
		if err != nil || got != want {
			t.Fatalf("team assignment = %t, want %t (%v)", got, want, err)
		}
	}
	t.Run("same refusal for outside accounts and unknown addresses", func(t *testing.T) {
		var details []string
		for _, email := range []string{outsider.Email, "unknown-" + suffix + "@test.local"} {
			var doc struct{ Errors []struct{ Detail string } }
			if err := json.Unmarshal([]byte(check(t, http.MethodPost, email, http.StatusUnprocessableEntity)), &doc); err != nil || len(doc.Errors) != 1 {
				t.Fatalf("reading 422: %+v (%v)", doc, err)
			}
			details = append(details, strings.ReplaceAll(doc.Errors[0].Detail, email, "<address>"))
		}
		if details[0] != details[1] || !strings.Contains(details[0], "add them to the organization") {
			t.Errorf("refusals = %q", details)
		}
		assertAssignment(t, outsider.ID, false)
	})
	t.Run("pending assignment can be added and removed by email", func(t *testing.T) {
		email := "pending-" + suffix + "@test.local"
		invitation, err := orgRepo.CreateInvitation(t.Context(), org.ID, email, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := orgRepo.DeleteMemberByID(invitation.ID, true); err != nil {
				t.Error(err)
			}
		})
		check(t, http.MethodPost, strings.ToUpper(email), http.StatusNoContent)
		assertAssignment(t, invitation.UserID, true)
		check(t, http.MethodDelete, strings.ToUpper(email), http.StatusNoContent)
		assertAssignment(t, invitation.UserID, false)
	})
	t.Run("a stale team member can be removed", func(t *testing.T) {
		create(&models.TeamMember{TeamID: team.ID, UserID: outsider.ID})
		check(t, http.MethodDelete, outsider.Email, http.StatusNoContent, "unknown-"+suffix+"@test.local")
		assertAssignment(t, outsider.ID, false)
	})
}
