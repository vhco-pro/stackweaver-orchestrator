// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The owners and viewers teams of an organization keep their names, the owners team is changed
// only by an owner and never loses its last member, and a removed organization member leaves the
// organization's teams with the membership. Managing teams or memberships does not include deciding
// what a team may do, nor the organization's settings and deletion.
//
// Skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type systemTeamsFixture struct {
	db        *gorm.DB
	router    *gin.Engine
	rbac      *rbac.Service
	orgRepo   *repository.OrganizationRepository
	org       *models.Organization
	project   *models.Project
	workspace *models.Workspace
	teams     map[string]*models.Team               // owners, viewers, managers, devs
	users     map[string]*models.User               // owner, manager, dev
	members   map[string]*models.OrganizationMember // by user
}

func TestTeamCreate_OrganizationAccessFailureRollsBackTeam(t *testing.T) {
	f := setupSystemTeams(t)
	name := "retry-team"
	path := "/api/v2/organizations/" + f.org.Name + "/teams"
	body := storedAsSentDocument(t, "teams", map[string]any{
		"name": name, "visibility": "organization", "organization-access": map[string]bool{"read-projects": true},
	})

	t.Run("interrupted access insert", func(t *testing.T) {
		const hook = "test:team-create-access-error"
		creates := f.db.Callback().Create()
		insertFailed := false
		if err := creates.Before("gorm:create").Register(hook, func(tx *gorm.DB) {
			if tx.Statement.Schema != nil && tx.Statement.Schema.ModelType == reflect.TypeFor[models.TeamOrganizationAccess]() {
				insertFailed = true
				_ = tx.AddError(errors.New("organization access insert unavailable"))
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := creates.Remove(hook); err != nil {
				t.Error(err)
			}
		})
		f.call(t, "owner", http.MethodPost, path, body, http.StatusInternalServerError)
		if !insertFailed {
			t.Fatal("the request did not reach the organization access insert")
		}
	})

	var teams int64
	if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.org.ID, name).Count(&teams).Error; err != nil {
		t.Fatal(err)
	}
	if teams != 0 {
		t.Errorf("the failed create left %d team rows, want 0", teams)
	}

	code, response := storedAsSentCall(t, f.router, http.MethodPost, path, f.users["owner"].ID, body)
	if code != http.StatusCreated {
		t.Fatalf("retrying the same create = %d, want 201: %s", code, response)
	}
	id, _ := storedAsSentResource(t, response)
	code, response = storedAsSentCall(t, f.router, http.MethodGet, "/api/v2/teams/"+id, f.users["owner"].ID, "")
	if code != http.StatusOK {
		t.Fatalf("reading the created team = %d, want 200: %s", code, response)
	}
	_, attrs := storedAsSentResource(t, response)
	access, ok := attrs["organization-access"].(map[string]any)
	if !ok || access["read-projects"] != true {
		t.Errorf("stored organization access does not grant reading projects: %v", attrs["organization-access"])
	}
}

// setupSystemTeams seeds an organization with one owner, a manager whose team may manage teams, which
// includes memberships, and a developer whose team may write one workspace.
func setupSystemTeams(t *testing.T) *systemTeamsFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]
	f := &systemTeamsFixture{
		db:      db,
		org:     &models.Organization{ID: uuid.New(), Name: "systeams-" + sfx},
		teams:   map[string]*models.Team{},
		users:   map[string]*models.User{},
		members: map[string]*models.OrganizationMember{},
	}
	f.project = &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "systeams-" + sfx}
	f.workspace = &models.Workspace{ID: "ws-st" + sfx + "00000", ProjectID: f.project.ID, Name: "systeams-" + sfx}
	rows := []any{f.org, f.project, f.workspace}
	for _, name := range []string{"owners", "viewers", "managers", "devs"} {
		f.teams[name] = &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: name, Visibility: "organization"}
		rows = append(rows, f.teams[name])
	}
	for user, team := range map[string]string{"owner": "owners", "manager": "managers", "dev": "devs"} {
		u := &models.User{ID: uuid.New(), ZitadelSubject: "systeams-" + user + "-" + sfx, Email: "systeams-" + user + "-" + sfx + "@test.local"}
		m := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: u.ID}
		f.users[user], f.members[user] = u, m
		rows = append(rows, u, m, &models.TeamMember{ID: uuid.New(), TeamID: f.teams[team].ID, UserID: u.ID})
	}
	write := "write"
	rows = append(rows,
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: f.teams["managers"].ID, ManageTeams: true},
		&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: f.teams["devs"].ID, WorkspaceID: f.workspace.ID, Access: &write},
	)
	t.Cleanup(func() {
		teamsOfOrg := db.Model(&models.Team{}).Select("id").Where("organization_id = ?", f.org.ID)
		for _, child := range []any{&models.TeamMember{}, &models.TeamOrganizationAccess{}, &models.TeamWorkspaceAccess{}, &models.TeamProjectAccess{}} {
			db.Where("team_id IN (?)", teamsOfOrg).Delete(child)
		}
		db.Where("organization_id = ?", f.org.ID).Delete(&models.Team{})
		db.Where("id = ?", f.workspace.ID).Delete(&models.Workspace{})
		db.Where("id = ?", f.project.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", f.org.ID).Delete(&models.Organization{})
		for _, u := range f.users {
			db.Where("id = ?", u.ID).Delete(&models.User{})
		}
	})
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	f.orgRepo = repository.NewOrganizationRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	userRepo := repository.NewUserRepository(db)
	authService := auth.NewService(userRepo)
	f.rbac = rbac.NewServiceWithTeams(f.orgRepo, teamRepo, repository.NewProjectRepository(db))
	teamH := NewTeamHandlerV2(teamRepo, f.orgRepo, authService, f.rbac)
	memberH := NewOrganizationMembershipHandlerV2(f.orgRepo, teamRepo, authService, f.rbac)
	teamMemberH := NewTeamMemberHandlerV2(teamRepo, f.orgRepo, authService, f.rbac)
	f.router = storedAsSentRouter()
	f.router.POST("/api/v2/organizations/:name/teams", teamH.Create)
	f.router.PATCH("/api/v2/organizations/:name/teams/:teamName", teamH.Update)
	f.router.PATCH("/api/v2/teams/:id", teamH.UpdateByID)
	f.router.GET("/api/v2/teams/:id", teamH.GetByID)
	f.router.GET("/api/v2/organizations/:name/teams", teamH.List)
	f.router.POST("/api/v2/organizations/:name/organization-memberships", memberH.Create)
	f.router.PATCH("/api/v2/organization-memberships/:id", memberH.Update)
	f.router.DELETE("/api/v2/organization-memberships/:id", memberH.Delete)
	f.router.DELETE("/api/v2/teams/:id/relationships/organization-memberships", teamMemberH.RemoveOrganizationMemberships)
	f.router.DELETE("/api/v2/teams/:id/relationships/users", teamMemberH.RemoveUsers)
	projectRepo := repository.NewProjectRepository(db)
	orgH := NewOrganizationHandlerV2(f.orgRepo, teamRepo, repository.NewAgentPoolRepository(db), authService, nil, f.rbac, db)
	wsAccessH := NewTeamWorkspaceAccessHandlerV2(teamRepo, repository.NewWorkspaceRepository(db), projectRepo, f.orgRepo, authService, f.rbac, nil)
	projAccessH := NewTeamProjectAccessHandlerV2(teamRepo, projectRepo, f.orgRepo, authService, f.rbac, nil)
	f.router.PATCH("/api/v2/organizations/:name", orgH.Update)
	f.router.DELETE("/api/v2/organizations/:name", orgH.Delete)
	f.router.GET("/api/v2/team-workspaces/:id", wsAccessH.Get)
	f.router.GET("/api/v2/team-projects/:id", projAccessH.GetByID)
	f.router.POST("/api/v2/team-workspaces", wsAccessH.Create)
	f.router.PATCH("/api/v2/team-workspaces/:id", wsAccessH.Update)
	f.router.DELETE("/api/v2/team-workspaces/:id", wsAccessH.Delete)
	f.router.POST("/api/v2/team-projects", projAccessH.Create)
	f.router.PATCH("/api/v2/team-projects/:id", projAccessH.UpdateByID)
	f.router.DELETE("/api/v2/team-projects/:id", projAccessH.DeleteByID)
	return f
}

func (f *systemTeamsFixture) call(t *testing.T, as, method, path, body string, want int) {
	t.Helper()
	if code, got := storedAsSentCall(t, f.router, method, path, f.users[as].ID, body); code != want {
		t.Errorf("%s %s as %s = %d, want %d (%s)", method, path, as, code, want, got)
	}
}

func (f *systemTeamsFixture) teamName(t *testing.T, team string) string {
	t.Helper()
	var row models.Team
	if err := f.db.First(&row, "id = ?", f.teams[team].ID).Error; err != nil {
		t.Fatalf("read team %s: %v", team, err)
	}
	return row.Name
}

func (f *systemTeamsFixture) teamRows(t *testing.T, user string) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.TeamMember{}).Where("user_id = ?", f.users[user].ID).Count(&n).Error; err != nil {
		t.Fatalf("count the teams of %s: %v", user, err)
	}
	return n
}

func (f *systemTeamsFixture) addOwner(t *testing.T, user string) {
	t.Helper()
	if err := f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: f.teams["owners"].ID, UserID: f.users[user].ID}).Error; err != nil {
		t.Fatalf("make %s an owner: %v", user, err)
	}
}

func TestSystemTeams_KeepTheirNames(t *testing.T) {
	f := setupSystemTeams(t)
	for _, as := range []string{"owner", "manager"} {
		for _, rename := range []struct{ team, to string }{
			{"owners", "former-owners"},
			{"viewers", "former-viewers"},
			{"managers", "owners"},
			{"managers", "viewers"},
		} {
			body := storedAsSentDocument(t, "teams", map[string]any{"name": rename.to})
			f.call(t, as, http.MethodPatch, "/api/v2/teams/"+f.teams[rename.team].ID.String(), body, http.StatusForbidden)
			f.call(t, as, http.MethodPatch, "/api/v2/organizations/"+f.org.Name+"/teams/"+rename.team, body, http.StatusForbidden)
			if got := f.teamName(t, rename.team); got != rename.team {
				t.Fatalf("team %s is now named %s", rename.team, got)
			}
		}
	}
	if owner, err := f.rbac.IsOrgOwner(t.Context(), f.users["manager"].ID, f.org.ID); err != nil || owner {
		t.Errorf("IsOrgOwner(manager) = %v, %v, want false", owner, err)
	}

	// Sending the current name back, as the tfe provider does, and renaming other teams still work.
	f.call(t, "owner", http.MethodPatch, "/api/v2/teams/"+f.teams["owners"].ID.String(),
		storedAsSentDocument(t, "teams", map[string]any{"name": "owners", "description": "edited"}), http.StatusOK)
	f.call(t, "manager", http.MethodPatch, "/api/v2/teams/"+f.teams["devs"].ID.String(),
		storedAsSentDocument(t, "teams", map[string]any{"name": "developers"}), http.StatusOK)
}

func TestSystemTeams_CreateRefusesTheirNamesAndStoresNothing(t *testing.T) {
	f := setupSystemTeams(t)
	for _, name := range []string{"owners", "viewers"} {
		// Without the seeded team no duplicate check can answer first.
		if err := f.db.Where("team_id = ?", f.teams[name].ID).Delete(&models.TeamMember{}).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Delete(&models.Team{}, "id = ?", f.teams[name].ID).Error; err != nil {
			t.Fatal(err)
		}
		f.call(t, "manager", http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams",
			storedAsSentDocument(t, "teams", map[string]any{"name": name}), http.StatusForbidden)
		var n int64
		if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.org.ID, name).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("a refused create stored a team named %s", name)
		}
	}
}

func TestSystemTeams_OnlyAnOwnerChangesTheOwnersTeam(t *testing.T) {
	f := setupSystemTeams(t)
	body := storedAsSentDocument(t, "teams", map[string]any{"description": "changed by a manager"})
	byID := "/api/v2/teams/" + f.teams["owners"].ID.String()
	byName := "/api/v2/organizations/" + f.org.Name + "/teams/owners"
	f.call(t, "manager", http.MethodPatch, byID, body, http.StatusForbidden)
	f.call(t, "manager", http.MethodPatch, byName, body, http.StatusForbidden)
	var row models.Team
	if err := f.db.First(&row, "id = ?", f.teams["owners"].ID).Error; err != nil {
		t.Fatal(err)
	}
	if row.Description != "" {
		t.Errorf("a refused update stored the description %q", row.Description)
	}
	f.call(t, "owner", http.MethodPatch, byID, body, http.StatusOK)
}

func TestOrganizationMembershipUpdate_ReturnsVisibleTeams(t *testing.T) {
	f := setupSystemTeams(t)
	secretTeam := f.teams["viewers"]
	if err := f.db.Model(secretTeam).Update("visibility", "secret").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.TeamMember{TeamID: secretTeam.ID, UserID: f.users["dev"].ID}).Error; err != nil {
		t.Fatal(err)
	}
	id := f.members["dev"].ID.String()
	body := `{"data":{"type":"organization-memberships","id":"` + id + `","attributes":{"role":"member"}}}`
	for _, tc := range []struct {
		caller string
		want   map[string]bool
	}{
		{"owner", map[string]bool{f.teams["devs"].ID.String(): true, secretTeam.ID.String(): true}},
		{"manager", map[string]bool{f.teams["devs"].ID.String(): true}},
	} {
		t.Run(tc.caller, func(t *testing.T) {
			code, raw := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organization-memberships/"+id, f.users[tc.caller].ID, body)
			if code != http.StatusOK {
				t.Fatalf("updating membership returned %d, want 200 (%s)", code, raw)
			}
			var response struct {
				Data OrgMembershipResource `json:"data"`
			}
			if err := json.Unmarshal(raw, &response); err != nil {
				t.Fatal(err)
			}
			if response.Data.Relationships == nil {
				t.Fatal("membership response has no relationships")
			}
			teams := response.Data.Relationships.Teams.Data
			got := make(map[string]bool)
			for _, team := range teams {
				got[team.ID] = team.Type == "teams"
			}
			if len(teams) != len(tc.want) || !maps.Equal(got, tc.want) {
				t.Errorf("membership teams = %v, want %v", teams, tc.want)
			}
		})
	}
}

func TestOrganizationMembershipUpdate_ReadsTeamsFromOneSnapshot(t *testing.T) {
	f := setupSystemTeams(t)
	team := f.teams["viewers"]
	dev := f.users["dev"]
	const callback = "test:change_team_after_reading_visibility"
	changed := false
	queries := f.db.Callback().Query()
	if err := queries.After("gorm:query").Register(callback, func(read *gorm.DB) {
		if changed || read.Statement.Table != "teams" || !strings.Contains(read.Statement.SQL.String(), "LOWER(TRIM(visibility))") {
			return
		}
		changed = true
		// Commit on a separate connection after the visibility read and before the assignment read.
		err := f.db.WithContext(t.Context()).Transaction(func(write *gorm.DB) error {
			if err := write.Model(team).Update("visibility", "secret").Error; err != nil {
				return err
			}
			return write.Create(&models.TeamMember{TeamID: team.ID, UserID: dev.ID}).Error
		})
		if err != nil {
			_ = read.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queries.Remove(callback); err != nil {
			t.Error(err)
		}
	})

	id := f.members["dev"].ID.String()
	body := `{"data":{"type":"organization-memberships","id":"` + id + `"}}`
	patch := func(caller string) []jsonapi.ResourceID {
		t.Helper()
		code, raw := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organization-memberships/"+id, f.users[caller].ID, body)
		if code != http.StatusOK {
			t.Fatalf("updating membership returned %d, want 200 (%s)", code, raw)
		}
		var response struct {
			Data OrgMembershipResource `json:"data"`
		}
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatal(err)
		}
		if response.Data.Relationships == nil {
			t.Fatal("membership response has no relationships")
		}
		return response.Data.Relationships.Teams.Data
	}
	visible := jsonapi.ResourceID{ID: f.teams["devs"].ID.String(), Type: "teams"}
	if got := patch("manager"); !slices.Equal(got, []jsonapi.ResourceID{visible}) {
		t.Errorf("manager's membership teams = %v, want only the existing visible team %v", got, visible)
	}
	if !changed {
		t.Fatal("the assignment change did not run")
	}
	secret := jsonapi.ResourceID{ID: team.ID.String(), Type: "teams"}
	if got := patch("owner"); !slices.Contains(got, secret) {
		t.Errorf("owner's membership teams = %v, want the newly assigned team %v", got, secret)
	}
}

// An owner removes the member and adds them again while the update reads: the old identifier is gone,
// so the answer must not carry it beside the teams of the new membership.
func TestOrganizationMembershipUpdate_RemovedMeanwhile(t *testing.T) {
	f := setupSystemTeams(t)
	old := f.members["dev"]
	const callback = "test:replace_membership_before_the_snapshot"
	changed := false
	queries := f.db.Callback().Query()
	if err := queries.After("gorm:query").Register(callback, func(read *gorm.DB) {
		if changed || read.Statement.Table != "organizations" {
			return
		}
		changed = true
		if err := f.db.Delete(&models.OrganizationMember{}, "id = ?", old.ID).Error; err != nil {
			_ = read.AddError(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queries.Remove(callback); err != nil {
			t.Error(err)
		}
	})

	body := `{"data":{"type":"organization-memberships","id":"` + old.ID.String() + `"}}`
	code, raw := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/organization-memberships/"+old.ID.String(), f.users["owner"].ID, body)
	if !changed {
		t.Fatal("the membership was not removed during the request")
	}
	if code != http.StatusNotFound {
		t.Errorf("updating a membership removed meanwhile = %d, want 404 (%s)", code, raw)
	}
}

func TestTeamWrites_ReturnStoredDescription(t *testing.T) {
	f := setupSystemTeams(t)
	createPath := "/api/v2/organizations/" + f.org.Name + "/teams"
	check := func(method, path, body string, status int, description string) string {
		t.Helper()
		code, raw := storedAsSentCall(t, f.router, method, path, f.users["owner"].ID, body)
		if code != status {
			t.Fatalf("%s %s returned %d, want %d (%s)", method, path, code, status, raw)
		}
		var response struct {
			Data jsonapi.Resource[map[string]any] `json:"data"`
		}
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatal(err)
		}
		if got := response.Data.Attributes["description"]; got != description {
			t.Errorf("%s %s description = %v, want %q", method, path, got, description)
		}
		return response.Data.ID
	}
	id := check(http.MethodPost, createPath, `{"data":{"type":"teams","attributes":{"name":"release","description":"Release team"}}}`, http.StatusCreated, "Release team")
	check(http.MethodPatch, "/api/v2/teams/"+id, `{"data":{"type":"teams","attributes":{"description":"Release engineering"}}}`, http.StatusOK, "Release engineering")
	check(http.MethodGet, "/api/v2/teams/"+id, "", http.StatusOK, "Release engineering")
}

func TestOrganizationMembershipDelete_EndsTheMembersTeams(t *testing.T) {
	f := setupSystemTeams(t)
	dev := f.users["dev"].ID
	canWrite := func() bool {
		t.Helper()
		ok, err := f.rbac.CheckWorkspacePermission(t.Context(), dev, f.workspace.ID, rbac.PermissionWorkspaceWrite, f.project.ID)
		if err != nil {
			t.Fatalf("check workspace permission: %v", err)
		}
		return ok
	}
	if !canWrite() {
		t.Fatal("the developer cannot write the workspace before the removal")
	}

	// A team in another organization is not touched.
	other := &models.Organization{ID: uuid.New(), Name: f.org.Name + "-other"}
	otherTeam := &models.Team{ID: uuid.New(), OrganizationID: other.ID, Name: "devs"}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", otherTeam.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", otherTeam.ID).Delete(&models.Team{})
		f.db.Where("id = ?", other.ID).Delete(&models.Organization{})
	})
	for _, row := range []any{other, otherTeam, &models.TeamMember{ID: uuid.New(), TeamID: otherTeam.ID, UserID: dev}} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}

	f.call(t, "manager", http.MethodDelete, "/api/v2/organization-memberships/"+f.members["dev"].ID.String(), "", http.StatusNoContent)

	if in, err := f.orgRepo.UserInOrg(dev, f.org.ID); err != nil || in {
		t.Errorf("UserInOrg after the removal = %v, %v, want false", in, err)
	}
	if canWrite() {
		t.Error("the removed member can still write the workspace")
	}
	if n := f.teamRows(t, "dev"); n != 1 {
		t.Errorf("the removed member has %d team rows, want the other organization's one", n)
	}
}

func TestOrganizationMembershipCreate_RejectsMalformedInvitationEmail(t *testing.T) {
	f := setupSystemTeams(t)
	local := "invite-" + uuid.NewString()
	for _, email := range []string{local + ".example.test", local + "@", "Invitee <" + local + "@example.test>"} {
		users := f.db.Model(&models.User{}).Select("id").Where("email = ?", email)
		t.Cleanup(func() {
			if err := f.db.Where("organization_id = ? AND user_id IN (?)", f.org.ID, users).Delete(&models.OrganizationMember{}).Error; err != nil {
				t.Errorf("removing test invitation: %v", err)
			}
			if err := f.db.Where("email = ?", email).Delete(&models.User{}).Error; err != nil {
				t.Errorf("removing test invitee: %v", err)
			}
		})
		body := storedAsSentDocument(t, "organization-memberships", map[string]any{"email": email})
		path := "/api/v2/organizations/" + f.org.Name + "/organization-memberships"
		f.call(t, "owner", http.MethodPost, path, body, http.StatusUnprocessableEntity)
		var count int64
		if err := f.db.Model(&models.User{}).Where("email = ?", email).Count(&count).Error; err != nil || count != 0 {
			t.Errorf("invitee rows for %q = %d, want 0 (error: %v)", email, count, err)
		}
	}
}

func TestOrganizationMembershipDelete_ProtectsOwners(t *testing.T) {
	f := setupSystemTeams(t)
	ownerMembership := "/api/v2/organization-memberships/" + f.members["owner"].ID.String()

	// Only an owner removes an owner, as for the owners team's own membership routes.
	f.call(t, "manager", http.MethodDelete, ownerMembership, "", http.StatusForbidden)
	// The last owner stays.
	f.call(t, "owner", http.MethodDelete, ownerMembership, "", http.StatusUnprocessableEntity)
	if _, err := f.orgRepo.GetMember(f.org.ID, f.users["owner"].ID); err != nil {
		t.Errorf("the last owner's membership after a refused removal: %v", err)
	}
	if n := f.teamRows(t, "owner"); n != 1 {
		t.Errorf("the last owner has %d team rows, want 1", n)
	}
	// With a second owner the first can go.
	f.addOwner(t, "dev")
	f.call(t, "dev", http.MethodDelete, ownerMembership, "", http.StatusNoContent)
}

func TestTeamMembers_OwnersKeepsItsLastMember(t *testing.T) {
	f := setupSystemTeams(t)
	owners := "/api/v2/teams/" + f.teams["owners"].ID.String() + "/relationships/"
	membership := func(users ...string) string {
		body := ""
		for i, u := range users {
			if i > 0 {
				body += ","
			}
			body += `{"type":"organization-memberships","id":"` + f.members[u].ID.String() + `"}`
		}
		return `{"data":[` + body + `]}`
	}
	byEmail := `{"data":[{"type":"users","id":"` + f.users["owner"].Email + `"}]}`

	f.call(t, "owner", http.MethodDelete, owners+"organization-memberships", membership("owner"), http.StatusUnprocessableEntity)
	f.call(t, "owner", http.MethodDelete, owners+"users", byEmail, http.StatusUnprocessableEntity)

	// Removing every owner in one request removes none of them.
	f.addOwner(t, "dev")
	f.call(t, "owner", http.MethodDelete, owners+"organization-memberships", membership("owner", "dev"), http.StatusUnprocessableEntity)
	if a, b := f.teamRows(t, "owner"), f.teamRows(t, "dev"); a != 1 || b != 2 {
		t.Errorf("team rows after a refused removal: owner %d, dev %d, want 1 and 2", a, b)
	}
	f.call(t, "dev", http.MethodDelete, owners+"users", byEmail, http.StatusNoContent)

	// Any other team may be emptied.
	f.call(t, "manager", http.MethodDelete, "/api/v2/teams/"+f.teams["devs"].ID.String()+"/relationships/organization-memberships",
		membership("dev"), http.StatusNoContent)
}

func TestOrganizationMembershipDelete_RevokesTheMembersOwnKeys(t *testing.T) {
	f := setupSystemTeams(t)
	dev := f.users["dev"].ID
	key := func(name string, edit func(*models.APIKey)) uuid.UUID {
		t.Helper()
		k := &models.APIKey{
			ID: uuid.New(), UserID: &dev, Kind: models.APIKeyKindOrg, Name: name, KeyHash: uuid.NewString(), KeyPrefix: "tfe-test",
			OrganizationID: &f.org.ID, Scopes: models.StringArray{"org:" + f.org.ID.String() + ":write"},
		}
		if edit != nil {
			edit(k)
		}
		if err := f.db.Create(k).Error; err != nil {
			t.Fatalf("seed key %s: %v", name, err)
		}
		t.Cleanup(func() { f.db.Delete(&models.APIKey{}, "id = ?", k.ID) })
		return k.ID
	}
	own := key("own", nil)
	kept := map[string]uuid.UUID{
		"organization token": key("org token", func(k *models.APIKey) { k.IsOrgToken = true }),
		"team token":         key("team token", func(k *models.APIKey) { k.IsTeamToken = true }),
		"audit trail token":  key("audit token", func(k *models.APIKey) { k.IsAuditToken = true }),
		"agent token":        key("agent token", func(k *models.APIKey) { k.IsAgentToken = true }),
		"launcher token": key("launcher token", func(k *models.APIKey) {
			k.Scopes = models.StringArray{"runner:" + uuid.NewString() + ":jobs"}
		}),
		"user token": key("user token", func(k *models.APIKey) {
			k.Kind, k.OrganizationID, k.Scopes = models.APIKeyKindUser, nil, nil
		}),
	}
	f.call(t, "owner", http.MethodDelete, "/api/v2/organization-memberships/"+f.members["dev"].ID.String(), "", http.StatusNoContent)
	exists := func(id uuid.UUID) bool {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.APIKey{}).Where("id = ?", id).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if exists(own) {
		t.Error("the removed member's own organization key still exists")
	}
	for name, id := range kept {
		if !exists(id) {
			t.Errorf("the %s was deleted with its creator's membership", name)
		}
	}
}

func TestOrganizationSettingsAndDeletion_AreTheOwners(t *testing.T) {
	f := setupSystemTeams(t)
	path := "/api/v2/organizations/" + f.org.Name
	body := storedAsSentDocument(t, "organizations", map[string]any{"description": "changed"})
	for _, as := range []string{"manager", "dev"} {
		f.call(t, as, http.MethodPatch, path, body, http.StatusForbidden)
		f.call(t, as, http.MethodDelete, path, "", http.StatusForbidden)
	}
	org, err := f.orgRepo.GetByID(f.org.ID)
	if err != nil {
		t.Fatalf("the organization after refused requests: %v", err)
	}
	if org.Description != "" {
		t.Errorf("a refused update stored description %q", org.Description)
	}
	f.call(t, "owner", http.MethodPatch, path, body, http.StatusOK)
}

func TestTeamOrganizationAccess_NeedsItsOwnPermission(t *testing.T) {
	f := setupSystemTeams(t)
	managers := "/api/v2/teams/" + f.teams["managers"].ID.String()
	byName := "/api/v2/organizations/" + f.org.Name + "/teams/managers"
	raise := storedAsSentDocument(t, "teams", map[string]any{
		"description": "raised", "organization-access": map[string]any{"manage-workspaces": true},
	})
	access := func() models.TeamOrganizationAccess {
		t.Helper()
		var row models.TeamOrganizationAccess
		if err := f.db.First(&row, "team_id = ?", f.teams["managers"].ID).Error; err != nil {
			t.Fatal(err)
		}
		return row
	}
	f.call(t, "manager", http.MethodPatch, managers, raise, http.StatusForbidden)
	f.call(t, "manager", http.MethodPatch, byName, raise, http.StatusForbidden)
	// A visible team, so the refusal is the one for the access and not the one for a secret team.
	code, refusal := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams", f.users["manager"].ID,
		storedAsSentDocument(t, "teams", map[string]any{"name": "raised", "visibility": "organization", "organization-access": map[string]any{"manage-workspaces": true}}))
	if code != http.StatusForbidden || !strings.Contains(string(refusal), "Manage organization access") {
		t.Errorf("a create that raises the access = %d, want the organization access refusal (%s)", code, refusal)
	}
	if access().ManageWorkspaces {
		t.Error("a refused update stored manage-workspaces")
	}
	var created int64
	if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.org.ID, "raised").Count(&created).Error; err != nil || created != 0 {
		t.Errorf("a refused create stored %d teams (%v)", created, err)
	}

	// Without a change to the access the same requests are ordinary team management.
	f.call(t, "manager", http.MethodPatch, managers, storedAsSentDocument(t, "teams", map[string]any{
		"description": "edited", "organization-access": map[string]any{"manage-teams": true, "manage-workspaces": false},
	}), http.StatusOK)
	// A new team is secret unless the request says otherwise, as in Terraform Enterprise, and
	// managing teams alone does not create a secret team: the manager names a visible one.
	f.call(t, "manager", http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams",
		storedAsSentDocument(t, "teams", map[string]any{"name": "plain", "organization-access": map[string]any{"manage-workspaces": false}}), http.StatusForbidden)
	if code, refusal := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams", f.users["manager"].ID,
		storedAsSentDocument(t, "teams", map[string]any{"name": "plain"})); code != http.StatusForbidden || !strings.Contains(string(refusal), "Access Secret Teams") {
		t.Errorf("a create without a visibility = %d, want the secret team refusal (%s)", code, refusal)
	}
	if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.org.ID, "plain").Count(&created).Error; err != nil || created != 0 {
		t.Errorf("a refused create of a secret team stored %d teams (%v)", created, err)
	}
	f.call(t, "manager", http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams",
		storedAsSentDocument(t, "teams", map[string]any{"name": "plain", "visibility": "organization", "organization-access": map[string]any{"manage-workspaces": false}}), http.StatusCreated)

	// Access that grants the same, as the web app sends it, passes and leaves the stored flags alone.
	if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", f.teams["managers"].ID).Update("manage_membership", true).Error; err != nil {
		t.Fatal(err)
	}
	f.call(t, "manager", http.MethodPatch, managers, storedAsSentDocument(t, "teams", map[string]any{
		"visibility": "secret", "organization-access": map[string]any{"manage-teams": true, "manage-membership": false},
	}), http.StatusOK)
	if !access().ManageMembership {
		t.Error("a request by a caller who may not change the access rewrote it")
	}
	// An owner may send the owners team's access back, as the web app does: the broadest of each group.
	if err := f.db.Create(&models.TeamOrganizationAccess{
		ID: uuid.New(), TeamID: f.teams["owners"].ID, ManageOrganizationAccess: true, ManageTeams: true, ManageMembership: true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	ownersTeam := "/api/v2/teams/" + f.teams["owners"].ID.String()
	f.call(t, "owner", http.MethodPatch, ownersTeam, storedAsSentDocument(t, "teams", map[string]any{
		"description": "edited", "organization-access": map[string]any{"manage-organization-access": true, "manage-teams": false, "manage-membership": false},
	}), http.StatusOK)
	f.call(t, "owner", http.MethodPatch, ownersTeam, storedAsSentDocument(t, "teams", map[string]any{
		"organization-access": map[string]any{"manage-organization-access": false},
	}), http.StatusForbidden)
	var kept models.TeamOrganizationAccess
	if err := f.db.First(&kept, "team_id = ?", f.teams["owners"].ID).Error; err != nil || !kept.ManageTeams || !kept.ManageMembership || !kept.ManageOrganizationAccess {
		t.Errorf("the owners team's access was rewritten: %+v, %v", kept, err)
	}

	// The owner grants the permission, which carries team management with it.
	f.call(t, "owner", http.MethodPatch, managers, storedAsSentDocument(t, "teams", map[string]any{
		"organization-access": map[string]any{"manage-organization-access": true},
	}), http.StatusOK)
	f.call(t, "manager", http.MethodPatch, managers, raise, http.StatusOK)
	if !access().ManageWorkspaces {
		t.Error("manage-organization-access did not let the change through")
	}
}

func TestTeamAccess_NeedsAdminOnTheTarget(t *testing.T) {
	f := setupSystemTeams(t)
	team := map[string]any{"data": map[string]any{"type": "teams", "id": f.teams["managers"].ID.String()}}
	document := func(kind, target, targetID string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": map[string]any{
			"type": kind, "attributes": map[string]any{"access": "admin"},
			"relationships": map[string]any{"team": team, target: map[string]any{"data": map[string]any{"type": target + "s", "id": targetID}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	workspace := document("team-workspaces", "workspace", f.workspace.ID)
	project := document("team-projects", "project", f.project.ID.String())
	var devs models.TeamWorkspaceAccess
	if err := f.db.First(&devs, "team_id = ?", f.teams["devs"].ID).Error; err != nil {
		t.Fatal(err)
	}
	devsPath := "/api/v2/team-workspaces/" + devs.ID.String()
	toAdmin := storedAsSentDocument(t, "team-workspaces", map[string]any{"access": "admin"})

	f.call(t, "manager", http.MethodPost, "/api/v2/team-workspaces", workspace, http.StatusForbidden)
	f.call(t, "manager", http.MethodPost, "/api/v2/team-projects", project, http.StatusForbidden)
	f.call(t, "manager", http.MethodPatch, devsPath, toAdmin, http.StatusForbidden)
	f.call(t, "manager", http.MethodDelete, devsPath, "", http.StatusForbidden)
	read := "read"
	devsProject := &models.TeamProjectAccess{ID: uuid.New(), TeamID: f.teams["devs"].ID, ProjectID: f.project.ID, Access: &read}
	if err := f.db.Create(devsProject).Error; err != nil {
		t.Fatal(err)
	}
	devsProjectPath := "/api/v2/team-projects/" + devsProject.ID.String()
	projectToAdmin := storedAsSentDocument(t, "team-projects", map[string]any{"access": "admin"})
	f.call(t, "manager", http.MethodPatch, devsProjectPath, projectToAdmin, http.StatusForbidden)
	f.call(t, "manager", http.MethodDelete, devsProjectPath, "", http.StatusForbidden)

	// An owner may, and so may a team manager who administers the project.
	f.call(t, "owner", http.MethodPost, "/api/v2/team-projects", project, http.StatusCreated)
	f.call(t, "manager", http.MethodPost, "/api/v2/team-workspaces", workspace, http.StatusCreated)
	f.call(t, "manager", http.MethodPatch, devsPath, toAdmin, http.StatusOK)
	f.call(t, "manager", http.MethodPatch, devsProjectPath, projectToAdmin, http.StatusOK)
	f.call(t, "manager", http.MethodDelete, devsProjectPath, "", http.StatusNoContent)
}

// A team's permission flags say what the API lets the caller do to that team, so a client never
// offers what the API then refuses. They are the same in the listing as on the team itself.
func TestTeamPermissionFlags_MatchWhatTheAPIAllows(t *testing.T) {
	f := setupSystemTeams(t)
	// The developers' team may manage memberships, and one more user may change organization access.
	if err := f.db.Create(&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: f.teams["devs"].ID, ManageMembership: true}).Error; err != nil {
		t.Fatal(err)
	}
	flags := func(membership, destroy, access, token, visibility bool) map[string]bool {
		return map[string]bool{
			"can-update-membership": membership, "can-destroy": destroy, "can-update-organization-access": access,
			"can-update-api-token": token, "can-update-visibility": visibility,
		}
	}
	check := func(as, team string, want map[string]bool) {
		t.Helper()
		type resource struct {
			ID         string `json:"id"`
			Attributes struct {
				Permissions map[string]bool `json:"permissions"`
			} `json:"attributes"`
		}
		id := f.teams[team].ID.String()
		var one struct {
			Data resource `json:"data"`
		}
		var list struct {
			Data []resource `json:"data"`
		}
		for path, into := range map[string]any{"/api/v2/teams/" + id: &one, "/api/v2/organizations/" + f.org.Name + "/teams?page[size]=100": &list} {
			code, body := storedAsSentCall(t, f.router, http.MethodGet, path, f.users[as].ID, "")
			if code != http.StatusOK {
				t.Fatalf("GET %s as %s = %d (%s)", path, as, code, body)
			}
			if err := json.Unmarshal(body, into); err != nil {
				t.Fatal(err)
			}
		}
		if !maps.Equal(one.Data.Attributes.Permissions, want) {
			t.Errorf("%s on %s: %v, want %v", as, team, one.Data.Attributes.Permissions, want)
		}
		i := slices.IndexFunc(list.Data, func(r resource) bool { return r.ID == id })
		if i < 0 || !maps.Equal(list.Data[i].Attributes.Permissions, want) {
			t.Errorf("%s on %s in the listing: want %v", as, team, want)
		}
	}
	none := flags(false, false, false, false, false)

	check("owner", "owners", flags(true, false, false, true, true))
	check("owner", "viewers", flags(true, false, true, true, true))
	check("owner", "devs", flags(true, true, true, true, true))

	check("manager", "owners", none)
	check("manager", "viewers", flags(true, false, false, false, true))
	check("manager", "devs", flags(true, true, false, false, true))

	// Managing membership is about who is on a team, nothing else.
	check("dev", "owners", none)
	check("dev", "managers", flags(true, false, false, false, false))

	// Managing organization access includes managing teams.
	if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", f.teams["managers"].ID).Update("manage_organization_access", true).Error; err != nil {
		t.Fatal(err)
	}
	check("manager", "owners", none)
	check("manager", "devs", flags(true, true, true, false, true))
}

// A team manager whose project access is custom with team management "manage" sets other teams'
// access up to what they hold on the project themselves. They may lower or remove access that goes
// beyond it, and raise none, their own team's included. A project admin is not limited.
func TestTeamProjectAccess_IsCappedAtTheCallersOwn(t *testing.T) {
	f := setupSystemTeams(t)
	custom := func(edit map[string]any) map[string]any {
		row := map[string]any{"access": "custom", "project_settings": "read", "project_teams": "manage", "workspace_runs": "plan", "workspace_variables": "read"}
		maps.Copy(row, edit)
		return row
	}
	// give replaces a team's access to the project and returns its path.
	give := func(team string, columns map[string]any) string {
		t.Helper()
		if err := f.db.Where("team_id = ?", f.teams[team].ID).Delete(&models.TeamProjectAccess{}).Error; err != nil {
			t.Fatal(err)
		}
		row := &models.TeamProjectAccess{ID: uuid.New(), TeamID: f.teams[team].ID, ProjectID: f.project.ID}
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(row).Updates(columns).Error; err != nil {
			t.Fatal(err)
		}
		return "/api/v2/team-projects/" + row.ID.String()
	}
	level := func(access string) string {
		return storedAsSentDocument(t, "team-projects", map[string]any{"access": access})
	}
	// The API wants both blocks of a custom access; the least of each unless the case raises it.
	edit := func(project, workspace map[string]any) string {
		p := map[string]any{"settings": "read"}
		w := map[string]any{"runs": "read"}
		maps.Copy(p, project)
		maps.Copy(w, workspace)
		return storedAsSentDocument(t, "team-projects", map[string]any{"access": "custom", "project-access": p, "workspace-access": w})
	}
	const patch, remove = http.MethodPatch, http.MethodDelete

	own := give("managers", custom(nil))
	for _, access := range []string{"admin", "maintain", "write", "read"} {
		f.call(t, "manager", patch, own, level(access), http.StatusForbidden)
	}
	// One step above what the caller holds, in each kind of permission.
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"runs": "apply"}), http.StatusForbidden)
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"variables": "write"}), http.StatusForbidden)
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"state-versions": "read-outputs"}), http.StatusForbidden)
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"locking": true}), http.StatusForbidden)
	f.call(t, "manager", patch, own, edit(map[string]any{"settings": "update"}, nil), http.StatusForbidden)
	var stored models.TeamProjectAccess
	if err := f.db.First(&stored, "team_id = ?", f.teams["managers"].ID).Error; err != nil {
		t.Fatal(err)
	}
	if *stored.Access != "custom" || *stored.WorkspaceRuns != "plan" || *stored.WorkspaceVariables != "read" || stored.WorkspaceStateVersions != nil {
		t.Errorf("a refused request changed the caller's own access: %+v", stored)
	}

	// Another team: up to the caller's own access, and down from beyond it.
	devs := give("devs", map[string]any{"access": "custom", "workspace_runs": "read"})
	f.call(t, "manager", patch, devs, edit(nil, map[string]any{"runs": "plan"}), http.StatusOK)
	f.call(t, "manager", patch, devs, edit(nil, map[string]any{"runs": "apply"}), http.StatusForbidden)
	devs = give("devs", map[string]any{"access": "admin"})
	f.call(t, "manager", patch, devs, level("write"), http.StatusOK)
	f.call(t, "manager", patch, devs, level("maintain"), http.StatusForbidden)
	f.call(t, "manager", patch, devs, level("read"), http.StatusOK)
	f.call(t, "manager", patch, devs, level("write"), http.StatusForbidden)
	devs = give("devs", map[string]any{"access": "admin"})
	f.call(t, "manager", remove, devs, "", http.StatusNoContent)

	grant := func(access string) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": map[string]any{
			"type": "team-projects", "attributes": map[string]any{"access": access},
			"relationships": map[string]any{
				"team":    map[string]any{"data": map[string]any{"type": "teams", "id": f.teams["devs"].ID.String()}},
				"project": map[string]any{"data": map[string]any{"type": "projects", "id": f.project.ID.String()}},
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	f.call(t, "manager", http.MethodPost, "/api/v2/team-projects", grant("read"), http.StatusForbidden)

	// What another of the caller's teams holds counts too.
	if err := f.db.Create(&models.TeamMember{ID: uuid.New(), TeamID: f.teams["viewers"].ID, UserID: f.users["manager"].ID}).Error; err != nil {
		t.Fatal(err)
	}
	give("viewers", map[string]any{"access": "read"})
	f.call(t, "manager", http.MethodPost, "/api/v2/team-projects", grant("read"), http.StatusCreated)

	// Write access and every custom permission together are still neither maintain nor admin.
	give("viewers", map[string]any{"access": "write"})
	// Maintain access includes managing run tasks, write access does not.
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"run-tasks": true}), http.StatusForbidden)
	give("viewers", map[string]any{"access": "maintain"})
	f.call(t, "manager", patch, own, edit(nil, map[string]any{"run-tasks": true}), http.StatusOK)
	give("viewers", map[string]any{"access": "write"})
	own = give("managers", custom(map[string]any{
		"project_settings": "delete", "project_variable_sets": "write", "workspace_runs": "apply", "workspace_sentinel_mocks": "read",
		"workspace_state_versions": "write", "workspace_variables": "write", "workspace_create": true, "workspace_locking": true,
		"workspace_move": true, "workspace_delete": true, "workspace_run_tasks": true,
	}))
	f.call(t, "manager", patch, own, level("admin"), http.StatusForbidden)
	f.call(t, "manager", patch, own, level("maintain"), http.StatusForbidden)
	devs = give("devs", map[string]any{"access": "read"})
	f.call(t, "manager", patch, devs, level("write"), http.StatusOK)

	// Organization-wide access counts: reading and managing every workspace.
	give("viewers", map[string]any{"access": "custom"})
	give("managers", custom(nil))
	devs = give("devs", map[string]any{"access": "custom", "workspace_runs": "read"})
	f.call(t, "manager", patch, devs, edit(nil, map[string]any{"runs": "apply"}), http.StatusForbidden)
	if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", f.teams["managers"].ID).Update("manage_workspaces", true).Error; err != nil {
		t.Fatal(err)
	}
	f.call(t, "manager", patch, devs, edit(nil, map[string]any{"runs": "apply", "variables": "write"}), http.StatusOK)
	f.call(t, "manager", patch, devs, level("admin"), http.StatusForbidden)
	if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", f.teams["managers"].ID).Update("manage_workspaces", false).Error; err != nil {
		t.Fatal(err)
	}

	// A project admin is not limited.
	give("managers", map[string]any{"access": "admin"})
	devs = give("devs", map[string]any{"access": "read"})
	f.call(t, "manager", patch, devs, level("admin"), http.StatusOK)
}

// TestTeamAccessRows_DoNotExistOutsideTheOrganization: a team's access to a workspace or a project,
// named by the access's own id, answers someone outside the organization as an id that names nothing.
func TestTeamAccessRows_DoNotExistOutsideTheOrganization(t *testing.T) {
	f := setupSystemTeams(t)
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "systeams-out-" + uuid.NewString()[:8], Email: "systeams-out-" + uuid.NewString()[:8] + "@test.local"}
	f.users["outsider"] = outsider // removed with the fixture's users
	read := "read"
	projectAccess := &models.TeamProjectAccess{ID: uuid.New(), TeamID: f.teams["devs"].ID, ProjectID: f.project.ID, Access: &read}
	for _, row := range []any{outsider, projectAccess} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	var workspaceAccess models.TeamWorkspaceAccess
	if err := f.db.First(&workspaceAccess, "team_id = ? AND workspace_id = ?", f.teams["devs"].ID, f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	patch := `{"data":{"type":"team-workspaces","attributes":{"access":"read"}}}`
	for _, route := range []struct{ path, existing, body string }{
		{"/api/v2/team-workspaces/", workspaceAccess.ID.String(), patch},
		{"/api/v2/team-projects/", projectAccess.ID.String(), strings.Replace(patch, "team-workspaces", "team-projects", 1)},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
			body := ""
			if method == http.MethodPatch {
				body = route.body
			}
			code, existing := storedAsSentCall(t, f.router, method, route.path+route.existing, outsider.ID, body)
			missingCode, missing := storedAsSentCall(t, f.router, method, route.path+uuid.NewString(), outsider.ID, body)
			if code != http.StatusNotFound || code != missingCode || string(existing) != string(missing) {
				t.Errorf("%s %s:id as an outsider: an access = %d %s, a missing one = %d %s; want the same 404",
					method, route.path, code, existing, missingCode, missing)
			}
		}
		// A member of the organization still reads it.
		if code, body := storedAsSentCall(t, f.router, http.MethodGet, route.path+route.existing, f.users["owner"].ID, ""); code != http.StatusOK {
			t.Errorf("GET %s:id as an owner = %d, want 200 (%s)", route.path, code, body)
		}
	}
	var kept int64
	f.db.Model(&models.TeamWorkspaceAccess{}).Where("id = ?", workspaceAccess.ID).Count(&kept)
	if kept != 1 {
		t.Error("an outsider's request removed the workspace access")
	}
}

// The owners team's access row is written when the organization is created, with every permission but
// the Ansible ones, and no request changes it. A row that predates one of the permissions has it at its
// zero value. An owner who sends the team's document back unchanged is let through in each case, and the
// row stays as it is.
func TestOwnersTeam_TakesItsOwnDocumentBack(t *testing.T) {
	f := setupSystemTeams(t)
	owners := "/api/v2/teams/" + f.teams["owners"].ID.String()
	access := func(t *testing.T) (rows []models.TeamOrganizationAccess) {
		t.Helper()
		if err := f.db.Where("team_id = ?", f.teams["owners"].ID).Find(&rows).Error; err != nil {
			t.Fatal(err)
		}
		return rows
	}
	sendBack := func(t *testing.T) {
		t.Helper()
		before := access(t)
		code, body := storedAsSentCall(t, f.router, http.MethodGet, owners, f.users["owner"].ID, "")
		if code != http.StatusOK {
			t.Fatalf("read the owners team = %d (%s)", code, body)
		}
		var doc struct {
			Data struct {
				Attributes map[string]any `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		sent, _ := doc.Data.Attributes["organization-access"].(map[string]any)
		if len(sent) == 0 {
			t.Fatalf("the document shows no organization access: %s", body)
		}
		f.call(t, "owner", http.MethodPatch, owners, storedAsSentDocument(t, "teams", map[string]any{"organization-access": sent}), http.StatusOK)
		if after := access(t); !reflect.DeepEqual(before, after) {
			t.Errorf("the owners team's access was rewritten: %+v, was %+v", after, before)
		}
	}
	t.Run("without a row", sendBack)

	stored := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: f.teams["owners"].ID}
	row := reflect.ValueOf(stored).Elem()
	var flags []string
	for i := range row.NumField() {
		if name := row.Type().Field(i).Name; row.Field(i).Kind() == reflect.Bool && !strings.Contains(name, "Ansible") {
			row.Field(i).SetBool(true)
			flags = append(flags, name)
		}
	}
	if err := f.db.Create(stored).Error; err != nil {
		t.Fatal(err)
	}
	t.Run("as it is created", sendBack)
	for _, flag := range flags {
		t.Run("without "+flag, func(t *testing.T) {
			column := f.db.NamingStrategy.ColumnName("", flag)
			set := func(value bool) {
				t.Helper()
				if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("id = ?", stored.ID).UpdateColumn(column, value).Error; err != nil {
					t.Fatal(err)
				}
			}
			set(false)
			defer set(true)
			sendBack(t)
		})
	}
}
