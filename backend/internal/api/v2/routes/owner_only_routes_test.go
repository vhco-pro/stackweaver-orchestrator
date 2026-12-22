// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Two rules that name the organization's owners, through the router the server mounts: a workspace
// that still manages resources is force-deleted by an owner only while the organization does not
// allow force deletes, and only an owner's user token keeps working once the organization turns user
// tokens off. A team that may manage membership is not an owner for either.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// delegateToken seeds a member whose team manages membership and administers wsInP, and mints the
// member's user token.
func delegateToken(t *testing.T, f *scopedTokensFixture) string {
	t.Helper()
	s := uuid.NewString()[:8]
	user := models.User{ID: uuid.New(), ZitadelSubject: "delegate-" + s, Email: "delegate-" + s + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "delegates-" + s}
	admin := "admin"
	for _, row := range []any{
		&user, &team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageMembership: true},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.wsInP.ID, Access: &admin},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateUserToken(user.ID, "delegate-"+s, nil)
	if err != nil {
		t.Fatalf("mint the delegate's user token: %v", err)
	}
	return token
}

func ownerToken(t *testing.T, f *scopedTokensFixture) string {
	t.Helper()
	_, token, err := f.keys.CreateUserToken(f.owner.ID, "owner-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint the owner's user token: %v", err)
	}
	return token
}

func (f *scopedTokensFixture) setOrg(t *testing.T, column string, value bool) {
	t.Helper()
	if err := f.h.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update(column, value).Error; err != nil {
		t.Fatalf("set %s: %v", column, err)
	}
}

func TestForceDelete_NeedsAnOwnerWhileResourcesAreManaged(t *testing.T) {
	f := setupScopedTokens(t)
	delegate, owner := delegateToken(t, f), ownerToken(t, f)
	f.setOrg(t, "allow_force_delete_workspaces", false)
	run := models.Run{ID: "run-own" + uuid.NewString()[:8] + "000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatalf("seed an applied run: %v", err)
	}
	byID := "/api/v2/workspaces/" + f.wsInP.ID
	byName := "/api/v2/organizations/" + f.org.Name + "/workspaces/" + f.wsInP.Name + "?force=true"
	for _, path := range []string{byID, byName} {
		if rec := f.do(t, delegate, http.MethodDelete, path, nil); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE %s as the delegate = %d, want 403 (%s)", path, rec.Code, rec.Body.String())
		}
	}
	if rec := f.do(t, owner, http.MethodDelete, byID, nil); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE %s as an owner = %d, want 204 (%s)", byID, rec.Code, rec.Body.String())
	}
}

func TestForceDelete_FollowsTheOrganizationPolicy(t *testing.T) {
	f := setupScopedTokens(t)
	delegate := delegateToken(t, f)
	f.setOrg(t, "allow_force_delete_workspaces", true)
	run := models.Run{ID: "run-pol" + uuid.NewString()[:8] + "000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatalf("seed an applied run: %v", err)
	}
	if rec := f.do(t, delegate, http.MethodDelete, "/api/v2/workspaces/"+f.wsInP.ID, nil); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE as a workspace admin = %d, want 204 (%s)", rec.Code, rec.Body.String())
	}
}

func TestDisabledUserTokens_ExemptOnlyOwners(t *testing.T) {
	f := setupScopedTokens(t)
	delegate, owner := delegateToken(t, f), ownerToken(t, f)
	path := "/api/v2/workspaces/" + f.wsInP.ID
	if rec := f.do(t, delegate, http.MethodGet, path, nil); rec.Code != http.StatusOK {
		t.Fatalf("GET %s as the delegate = %d, want 200 (%s)", path, rec.Code, rec.Body.String())
	}
	f.setOrg(t, "user_tokens_enabled", false)
	if rec := f.do(t, delegate, http.MethodGet, path, nil); rec.Code != http.StatusForbidden {
		t.Errorf("GET %s as the delegate with user tokens off = %d, want 403 (%s)", path, rec.Code, rec.Body.String())
	}
	if rec := f.do(t, owner, http.MethodGet, path, nil); rec.Code != http.StatusOK {
		t.Errorf("GET %s as an owner with user tokens off = %d, want 200 (%s)", path, rec.Code, rec.Body.String())
	}
}

// A team token stays the team's when the owner who created it leaves the organization; the leaver's
// own user token reads nothing there any more.
func TestMembershipDelete_KeepsTeamTokensWorking(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	leaver := models.User{ID: uuid.New(), ZitadelSubject: "leaver-" + s, Email: "leaver-" + s + "@test.local"}
	member := models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: leaver.ID}
	var owners models.Team
	if err := f.h.db.First(&owners, "organization_id = ? AND name = ?", f.org.ID, models.TeamNameOwners).Error; err != nil {
		t.Fatal(err)
	}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "bots-" + s}
	read := "read"
	for _, row := range []any{
		&leaver, &member, &team,
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: leaver.ID},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.wsInP.ID, Access: &read},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, teamToken, err := f.keys.CreateTeamToken(leaver.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatalf("mint the team token: %v", err)
	}
	_, userToken, err := f.keys.CreateUserToken(leaver.ID, "leaver-"+s, nil)
	if err != nil {
		t.Fatalf("mint the user token: %v", err)
	}
	if rec := f.do(t, ownerToken(t, f), http.MethodDelete, "/api/v2/organization-memberships/"+member.ID.String(), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("remove the member = %d (%s)", rec.Code, rec.Body.String())
	}
	path := "/api/v2/workspaces/" + f.wsInP.ID
	if rec := f.do(t, teamToken, http.MethodGet, path, nil); rec.Code != http.StatusOK {
		t.Errorf("GET %s with the team token = %d, want 200 (%s)", path, rec.Code, rec.Body.String())
	}
	if rec := f.do(t, userToken, http.MethodGet, path, nil); rec.Code != http.StatusForbidden {
		t.Errorf("GET %s with the leaver's user token = %d, want 403 (%s)", path, rec.Code, rec.Body.String())
	}
}
