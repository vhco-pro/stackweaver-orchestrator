// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Authorization regression matrix (AUD-114 harness, bootstrapped by the AUD-003 fix).
//
// Each authorization fix from the codebase audit (docs/internal/codebase-audit-2026-06-analysis.md)
// adds its endpoint × caller-role cases here so the missing-permission-check class can never ship
// silently again. The harness drives real handlers over real Postgres/GORM - no mocks - because the
// defect class lives in the handler↔rbac wiring, which mocks would hide.
//
// Gated behind the `integration` build tag; skips unless $TEST_DATABASE_URL is set, e.g.
// `postgres://iac:iac_password@localhost:5432/iac_platform`. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestAuthz

//go:build integration
// +build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// setupAuthzTestDB connects to $TEST_DATABASE_URL and makes sure it has the full schema.
func setupAuthzTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	// The full schema with the API's foreign-key delete rules, migrated once per test process.
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// testUserAuth impersonates a principal the way middleware.AuthMiddleware would: handlers read
// "user_id" from the gin context (auth.Service.GetUserFromContext). An empty header = anonymous.
func testUserAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if v := c.GetHeader("X-Test-User"); v != "" {
			if id, err := uuid.Parse(v); err == nil {
				c.Set("user_id", id)
			}
		}
		c.Next()
	}
}

// authzRequest performs a JSON:API request against the router as the given user.
func authzRequest(t *testing.T, router *gin.Engine, method, path string, asUser uuid.UUID, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	if asUser != uuid.Nil {
		req.Header.Set("X-Test-User", asUser.String())
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// --- AUD-003: team organization-membership endpoints ---

type teamAuthzFixture struct {
	router      *gin.Engine
	db          *gorm.DB
	teamRepo    *repository.TeamRepository
	ownersTeam  *models.Team            // orgA "owners"
	devTeam     *models.Team            // orgA "developers"
	leadsTeam   *models.Team            // orgA "leads", holds ManageTeams
	openTeam    *models.Team            // orgA, visible to every member; the others are secret
	owner       *models.User            // in orgA owners
	member      *models.User            // in orgA developers, no org-level permissions
	lead        *models.User            // in orgA leads (ManageTeams grant, NOT an owner)
	outsider    *models.User            // member of orgB only
	memberships map[uuid.UUID]uuid.UUID // userID -> orgA OrganizationMember.ID
}

func setupTeamAuthzFixture(t *testing.T) *teamAuthzFixture {
	t.Helper()
	db := setupAuthzTestDB(t)
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "authz-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "authz-b-" + sfx}
	users := map[string]*models.User{
		"owner":    {ID: uuid.New(), ZitadelSubject: "authz-owner-" + sfx, Email: "authz-owner-" + sfx + "@test.local"},
		"owner2":   {ID: uuid.New(), ZitadelSubject: "authz-owner2-" + sfx, Email: "authz-owner2-" + sfx + "@test.local"},
		"member":   {ID: uuid.New(), ZitadelSubject: "authz-member-" + sfx, Email: "authz-member-" + sfx + "@test.local"},
		"lead":     {ID: uuid.New(), ZitadelSubject: "authz-lead-" + sfx, Email: "authz-lead-" + sfx + "@test.local"},
		"outsider": {ID: uuid.New(), ZitadelSubject: "authz-out-" + sfx, Email: "authz-out-" + sfx + "@test.local"},
	}
	for _, o := range []*models.Organization{orgA, orgB} {
		if err := db.Create(o).Error; err != nil {
			t.Fatalf("create org: %v", err)
		}
	}
	for _, u := range users {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user: %v", err)
		}
	}

	memberships := map[uuid.UUID]uuid.UUID{}
	for _, name := range []string{"owner", "owner2", "member", "lead"} {
		m := &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: users[name].ID}
		if err := db.Create(m).Error; err != nil {
			t.Fatalf("create orgA membership: %v", err)
		}
		memberships[users[name].ID] = m.ID
	}
	outsiderMembership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: users["outsider"].ID}
	if err := db.Create(outsiderMembership).Error; err != nil {
		t.Fatalf("create orgB membership: %v", err)
	}
	memberships[users["outsider"].ID] = outsiderMembership.ID

	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "owners"}
	devTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "developers"}
	leadsTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "leads"}
	openTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "open", Visibility: "organization"}
	for _, tm := range []*models.Team{ownersTeam, devTeam, leadsTeam, openTeam} {
		if err := db.Create(tm).Error; err != nil {
			t.Fatalf("create team: %v", err)
		}
	}
	if err := db.Create(&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: leadsTeam.ID, ManageTeams: true}).Error; err != nil {
		t.Fatalf("create leads org access: %v", err)
	}
	// Two owners, so that a refused removal of one is refused for the caller's permission and not
	// because the owners team would be left empty.
	for _, m := range []models.TeamMember{
		{TeamID: ownersTeam.ID, UserID: users["owner"].ID},
		{TeamID: ownersTeam.ID, UserID: users["owner2"].ID},
		{TeamID: devTeam.ID, UserID: users["member"].ID},
		{TeamID: leadsTeam.ID, UserID: users["lead"].ID},
	} {
		m.ID = uuid.New()
		if err := db.Create(&m).Error; err != nil {
			t.Fatalf("create team member: %v", err)
		}
	}

	t.Cleanup(func() {
		teamIDs := []uuid.UUID{ownersTeam.ID, devTeam.ID, leadsTeam.ID, openTeam.ID}
		db.Where("team_id IN ?", teamIDs).Delete(&models.TeamMember{})
		db.Where("team_id IN ?", teamIDs).Delete(&models.TeamOrganizationAccess{})
		db.Where("id IN ?", teamIDs).Delete(&models.Team{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
		for _, u := range users {
			db.Where("id = ?", u.ID).Delete(&models.User{})
		}
	})

	teamRepo := repository.NewTeamRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	userRepo := repository.NewUserRepository(db)
	authService := auth.NewService(userRepo)
	rbacService := rbac.NewServiceWithTeams(orgRepo, teamRepo, repository.NewProjectRepository(db))
	h := NewTeamMemberHandlerV2(teamRepo, orgRepo, userRepo, authService, rbacService)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(testUserAuth())
	router.GET("/api/v2/teams/:id/relationships/organization-memberships", h.ListOrganizationMemberships)
	router.POST("/api/v2/teams/:id/relationships/organization-memberships", h.AddOrganizationMemberships)
	router.DELETE("/api/v2/teams/:id/relationships/organization-memberships", h.RemoveOrganizationMemberships)
	router.POST("/api/v2/teams/:id/relationships/users", h.AddUsers)
	router.DELETE("/api/v2/teams/:id/relationships/users", h.RemoveUsers)

	return &teamAuthzFixture{
		router:      router,
		db:          db,
		teamRepo:    teamRepo,
		ownersTeam:  ownersTeam,
		devTeam:     devTeam,
		leadsTeam:   leadsTeam,
		openTeam:    openTeam,
		owner:       users["owner"],
		member:      users["member"],
		lead:        users["lead"],
		outsider:    users["outsider"],
		memberships: memberships,
	}
}

// withSecretTeams gives the leads team the secret teams permission for the duration of fn, so the
// lead sees every secret team, the owners team included.
func (f *teamAuthzFixture) withSecretTeams(t *testing.T, fn func()) {
	t.Helper()
	set := func(on bool) {
		if err := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", f.leadsTeam.ID).
			Update("access_secret_teams", on).Error; err != nil {
			t.Fatalf("setting the secret teams permission: %v", err)
		}
	}
	set(true)
	defer set(false)
	fn()
}

func membershipPayload(membershipID uuid.UUID) map[string]any {
	return map[string]any{
		"data": []map[string]string{{"type": "organization-memberships", "id": membershipID.String()}},
	}
}

func (f *teamAuthzFixture) teamPath(teamID uuid.UUID) string {
	return "/api/v2/teams/" + teamID.String() + "/relationships/organization-memberships"
}

// usernamePayload builds the tfe_team_members wire body: the identifier is the JSON:API resource id
// of a "users" resource. Stackweaver resolves that id as an email.
func usernamePayload(identifier string) map[string]any {
	return map[string]any{
		"data": []map[string]string{{"type": "users", "id": identifier}},
	}
}

func (f *teamAuthzFixture) usersPath(teamID uuid.UUID) string {
	return "/api/v2/teams/" + teamID.String() + "/relationships/users"
}

func (f *teamAuthzFixture) userInTeam(t *testing.T, teamID, userID uuid.UUID) bool {
	t.Helper()
	members, err := f.teamRepo.GetMembers(teamID)
	if err != nil {
		t.Fatalf("get members: %v", err)
	}
	for _, m := range members {
		if m.ID == userID {
			return true
		}
	}
	return false
}

// TestAuthzTeamMembers_AddOrganizationMemberships is the AUD-003 escalation matrix:
// POST /teams/:id/relationships/organization-memberships must be denied for callers
// without team-management permission, and the owners team must only be manageable by owners.
func TestAuthzTeamMembers_AddOrganizationMemberships(t *testing.T) {
	f := setupTeamAuthzFixture(t)

	cases := []struct {
		name       string
		caller     uuid.UUID
		team       uuid.UUID
		membership uuid.UUID
		wantStatus int
	}{
		// The AUD-003 exploit: a plain member adds their own membership to the owners team. The owners
		// team is secret, so to someone outside it who does not see every secret team it does not exist.
		{"member self-escalates to owners -> 404", f.member.ID, f.ownersTeam.ID, f.memberships[f.member.ID], http.StatusNotFound},
		// ManageTeams alone does not reach a secret team.
		{"lead with ManageTeams touches owners -> 404", f.lead.ID, f.ownersTeam.ID, f.memberships[f.lead.ID], http.StatusNotFound},
		// A plain member sees a visible team and still may not change who is in it.
		{"member adds to a visible team -> 403", f.member.ID, f.openTeam.ID, f.memberships[f.member.ID], http.StatusForbidden},
		// Plain member has no team-management permission at all.
		{"member adds to developers -> 403", f.member.ID, f.devTeam.ID, f.memberships[f.member.ID], http.StatusForbidden},
		// Cross-tenant: an orgB user mutating an orgA team (JWT identities bypass the org wall).
		{"outsider adds orgA member to developers -> 404", f.outsider.ID, f.devTeam.ID, f.memberships[f.member.ID], http.StatusNotFound},
		// Someone outside the organization sees none of its teams, visible or not.
		{"outsider adds orgA member to a visible team -> 404", f.outsider.ID, f.openTeam.ID, f.memberships[f.member.ID], http.StatusNotFound},
		// Anonymous (no user in context).
		{"anonymous -> 401", uuid.Nil, f.devTeam.ID, f.memberships[f.member.ID], http.StatusUnauthorized},
		// Legitimate paths must keep working.
		{"owner adds lead to developers -> 204", f.owner.ID, f.devTeam.ID, f.memberships[f.lead.ID], http.StatusNoContent},
		// Managing teams reaches a visible team the lead is not in.
		{"lead with ManageTeams adds a member to a visible team -> 204", f.lead.ID, f.openTeam.ID, f.memberships[f.owner.ID], http.StatusNoContent},
		{"owner manages owners team -> 204", f.owner.ID, f.ownersTeam.ID, f.memberships[f.lead.ID], http.StatusNoContent},
	}

	// The owners team is manageable by owners only, also for a team manager who sees it.
	f.withSecretTeams(t, func() {
		rec := authzRequest(t, f.router, http.MethodPost, f.teamPath(f.ownersTeam.ID), f.lead.ID, membershipPayload(f.memberships[f.lead.ID]))
		if rec.Code != http.StatusForbidden {
			t.Errorf("a team manager who sees the owners team adds to it: status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
		}
	})
	if f.userInTeam(t, f.ownersTeam.ID, f.lead.ID) {
		t.Error("a team manager added themselves to the owners team")
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := authzRequest(t, f.router, http.MethodPost, f.teamPath(tc.team), tc.caller, membershipPayload(tc.membership))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// Denied additions must not have mutated membership.
	if f.userInTeam(t, f.ownersTeam.ID, f.member.ID) {
		t.Error("denied request still added member to owners team - escalation not closed")
	}
	if !f.userInTeam(t, f.openTeam.ID, f.owner.ID) {
		t.Error("the team manager's addition to the visible team did not persist")
	}
	if f.userInTeam(t, f.ownersTeam.ID, f.lead.ID) == false {
		// owner added lead to owners in the last legit case above
		t.Error("owner-approved addition to owners team did not persist")
	}
}

// TestAuthzTeamMembers_AddUsers covers the tfe_team_members (username→email) endpoint: the same
// AUD-003 permission gate, plus email resolution and the tenant-safety rule that a resolved user must
// already belong to the team's organization (no cross-org attach).
func TestAuthzTeamMembers_AddUsers(t *testing.T) {
	f := setupTeamAuthzFixture(t)

	cases := []struct {
		name       string
		caller     uuid.UUID
		team       uuid.UUID
		identifier string
		wantStatus int
	}{
		// Permission gate (same as the org-membership path).
		{"member without perms adds by email -> 403", f.member.ID, f.devTeam.ID, f.lead.Email, http.StatusForbidden},
		{"anonymous -> 401", uuid.Nil, f.devTeam.ID, f.lead.Email, http.StatusUnauthorized},
		// Tenant safety and no existence oracle: a user of another organization and an unknown
		// address both answer 422 "not a member of this organization", so a caller cannot tell
		// from the status whether an address exists in some other organization.
		{"owner adds cross-org user by email -> 422", f.owner.ID, f.devTeam.ID, f.outsider.Email, http.StatusUnprocessableEntity},
		{"owner adds unknown email -> 422", f.owner.ID, f.devTeam.ID, "nobody-" + uuid.NewString()[:8] + "@test.local", http.StatusUnprocessableEntity},
		// Happy path: owner adds an orgA member by email.
		{"owner adds lead by email -> 204", f.owner.ID, f.devTeam.ID, f.lead.Email, http.StatusNoContent},
		// Case-insensitive email resolution.
		{"owner adds member by UPPERCASE email -> 204", f.owner.ID, f.devTeam.ID, strings.ToUpper(f.member.Email), http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := authzRequest(t, f.router, http.MethodPost, f.usersPath(tc.team), tc.caller, usernamePayload(tc.identifier))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// The cross-org answer and the unknown-address answer must match, not only in status, so
	// nothing but the echoed address distinguishes an address that exists in another organization
	// from one that does not exist at all.
	unknownEmail := "nobody-" + uuid.NewString()[:8] + "@test.local"
	crossOrg := authzRequest(t, f.router, http.MethodPost, f.usersPath(f.devTeam.ID), f.owner.ID, usernamePayload(f.outsider.Email))
	unknown := authzRequest(t, f.router, http.MethodPost, f.usersPath(f.devTeam.ID), f.owner.ID, usernamePayload(unknownEmail))
	if crossOrg.Code != unknown.Code {
		t.Fatalf("cross-org %d vs unknown %d: statuses differ, an existence oracle", crossOrg.Code, unknown.Code)
	}
	// Compare the decoded error document with each body's own address blanked, and the headers,
	// so neither the JSON structure nor a header distinguishes the two.
	decode := func(rec *httptest.ResponseRecorder, email string) map[string]any {
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		// Blank each occurrence of the echoed address inside the decoded strings.
		var blank func(any) any
		blank = func(v any) any {
			switch x := v.(type) {
			case string:
				return strings.ReplaceAll(x, email, "<addr>")
			case []any:
				for i := range x {
					x[i] = blank(x[i])
				}
				return x
			case map[string]any:
				for k := range x {
					x[k] = blank(x[k])
				}
				return x
			}
			return v
		}
		return blank(doc).(map[string]any)
	}
	if !reflect.DeepEqual(decode(crossOrg, f.outsider.Email), decode(unknown, unknownEmail)) {
		t.Errorf("cross-org and unknown documents differ beyond the address:\n  cross-org: %s\n  unknown:   %s", crossOrg.Body.String(), unknown.Body.String())
	}
	if ct1, ct2 := crossOrg.Header().Get("Content-Type"), unknown.Header().Get("Content-Type"); ct1 != ct2 {
		t.Errorf("cross-org and unknown Content-Type differ: %q vs %q", ct1, ct2)
	}

	// The happy-path add must have persisted; the cross-org add must not have.
	if !f.userInTeam(t, f.devTeam.ID, f.lead.ID) {
		t.Error("owner-approved add-by-email did not persist")
	}
	if f.userInTeam(t, f.devTeam.ID, f.outsider.ID) {
		t.Error("cross-org user was attached to the team despite the 422 tenant gate")
	}
}

// TestAuthzTeamMembers_RemoveUsers covers the tfe_team_members remove path (username→email): it must
// remove the named member while leaving the rest of the team intact, honor the AUD-003 permission gate,
// and be forgiving of unknown identifiers (so destroy / out-of-sync state doesn't error).
func TestAuthzTeamMembers_RemoveUsers(t *testing.T) {
	f := setupTeamAuthzFixture(t)

	// The developers team starts with `member` on it (see fixture setup). Add `lead` too so we can prove
	// a targeted removal leaves the other member in place.
	rec := authzRequest(t, f.router, http.MethodPost, f.usersPath(f.devTeam.ID), f.owner.ID, usernamePayload(f.lead.Email))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("precondition add lead: status %d (body: %s)", rec.Code, rec.Body.String())
	}
	if !f.userInTeam(t, f.devTeam.ID, f.member.ID) || !f.userInTeam(t, f.devTeam.ID, f.lead.ID) {
		t.Fatal("precondition: developers team should contain both member and lead")
	}

	cases := []struct {
		name       string
		caller     uuid.UUID
		identifier string
		wantStatus int
	}{
		{"member without perms removes lead -> 403", f.member.ID, f.lead.Email, http.StatusForbidden},
		{"anonymous -> 401", uuid.Nil, f.lead.Email, http.StatusUnauthorized},
		{"owner removes unknown email -> 204 (forgiving)", f.owner.ID, "nobody-" + uuid.NewString()[:8] + "@test.local", http.StatusNoContent},
		{"owner removes member by email -> 204", f.owner.ID, f.member.Email, http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := authzRequest(t, f.router, http.MethodDelete, f.usersPath(f.devTeam.ID), tc.caller, usernamePayload(tc.identifier))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// Targeted removal must have removed only `member`; `lead` (and the team) remain.
	if f.userInTeam(t, f.devTeam.ID, f.member.ID) {
		t.Error("member was not removed from the team")
	}
	if !f.userInTeam(t, f.devTeam.ID, f.lead.ID) {
		t.Error("lead was wrongly removed - remove is not targeted")
	}
}

// TestAuthzTeamMembers_RemoveOrganizationMemberships covers the lockout half of AUD-003:
// stripping owners from the owners team must require owner permission.
func TestAuthzTeamMembers_RemoveOrganizationMemberships(t *testing.T) {
	f := setupTeamAuthzFixture(t)

	cases := []struct {
		name       string
		caller     uuid.UUID
		team       uuid.UUID
		membership uuid.UUID
		wantStatus int
	}{
		// The owners team is secret: to these callers it does not exist.
		{"member strips owner from owners -> 404", f.member.ID, f.ownersTeam.ID, f.memberships[f.owner.ID], http.StatusNotFound},
		{"lead with ManageTeams strips owner from owners -> 404", f.lead.ID, f.ownersTeam.ID, f.memberships[f.owner.ID], http.StatusNotFound},
		{"outsider removes orgA member -> 404", f.outsider.ID, f.devTeam.ID, f.memberships[f.member.ID], http.StatusNotFound},
		{"member removes from a visible team -> 403", f.member.ID, f.openTeam.ID, f.memberships[f.member.ID], http.StatusForbidden},
		{"outsider removes from a visible team -> 404", f.outsider.ID, f.openTeam.ID, f.memberships[f.member.ID], http.StatusNotFound},
		{"anonymous -> 401", uuid.Nil, f.devTeam.ID, f.memberships[f.member.ID], http.StatusUnauthorized},
		{"owner removes member from developers -> 204", f.owner.ID, f.devTeam.ID, f.memberships[f.member.ID], http.StatusNoContent},
	}

	// The owners team is manageable by owners only, also for a team manager who sees it.
	f.withSecretTeams(t, func() {
		rec := authzRequest(t, f.router, http.MethodDelete, f.teamPath(f.ownersTeam.ID), f.lead.ID, membershipPayload(f.memberships[f.owner.ID]))
		if rec.Code != http.StatusForbidden {
			t.Errorf("a team manager who sees the owners team strips an owner: status = %d, want 403 (body: %s)", rec.Code, rec.Body.String())
		}
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := authzRequest(t, f.router, http.MethodDelete, f.teamPath(tc.team), tc.caller, membershipPayload(tc.membership))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	if f.userInTeam(t, f.ownersTeam.ID, f.owner.ID) == false {
		t.Error("denied removals still stripped the owner from the owners team - lockout not closed")
	}
	if f.userInTeam(t, f.devTeam.ID, f.member.ID) {
		t.Error("owner-approved removal from developers did not persist")
	}
}

// TestAuthzTeamMembers_ListOrganizationMemberships: the read side must at least be
// org-scoped - team membership rosters (usernames + emails) are tenant data.
func TestAuthzTeamMembers_ListOrganizationMemberships(t *testing.T) {
	f := setupTeamAuthzFixture(t)

	cases := []struct {
		name       string
		caller     uuid.UUID
		wantStatus int
	}{
		{"org member lists -> 200", f.member.ID, http.StatusOK},
		// The roster stays with the organization's members: to anyone else the team does not exist.
		{"outsider lists orgA team -> 404", f.outsider.ID, http.StatusNotFound},
		{"anonymous -> 401", uuid.Nil, http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := authzRequest(t, f.router, http.MethodGet, f.teamPath(f.devTeam.ID), tc.caller, nil)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// An outsider gets one answer for a secret team, a visible team and no team at all.
	missing := authzRequest(t, f.router, http.MethodGet, f.teamPath(uuid.New()), f.outsider.ID, nil)
	for name, team := range map[string]uuid.UUID{"a secret team": f.devTeam.ID, "a visible team": f.openTeam.ID} {
		rec := authzRequest(t, f.router, http.MethodGet, f.teamPath(team), f.outsider.ID, nil)
		if rec.Code != http.StatusNotFound || rec.Body.String() != missing.Body.String() {
			t.Errorf("an outsider listing %s = %d %s, a missing team = %d %s; want the same 404", name, rec.Code, rec.Body.String(), missing.Code, missing.Body.String())
		}
	}
	// A member who is in neither team still reads a visible team's roster.
	if rec := authzRequest(t, f.router, http.MethodGet, f.teamPath(f.openTeam.ID), f.lead.ID, nil); rec.Code != http.StatusOK {
		t.Errorf("a member listing a visible team = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
}

// TestSeesTeam_InsideItsOrganizationOnly: a visible team is seen by every member of its organization
// and by nobody outside it; a secret team by its members and by owners.
func TestSeesTeam_InsideItsOrganizationOnly(t *testing.T) {
	f := setupTeamAuthzFixture(t)
	service := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), f.teamRepo, repository.NewProjectRepository(f.db))
	for _, tc := range []struct {
		name   string
		caller *models.User
		team   *models.Team
		want   bool
	}{
		{"a member sees a visible team", f.member, f.openTeam, true},
		{"an outsider sees no visible team", f.outsider, f.openTeam, false},
		{"an outsider sees no secret team", f.outsider, f.devTeam, false},
		{"a member sees the secret team they are in", f.member, f.devTeam, true},
		{"a member sees no secret team they are not in", f.member, f.ownersTeam, false},
		{"an owner sees every secret team", f.owner, f.devTeam, true},
	} {
		got, err := service.SeesTeam(context.Background(), tc.caller.ID, tc.team)
		if err != nil || got != tc.want {
			t.Errorf("%s: sees = %t (%v), want %t", tc.name, got, err, tc.want)
		}
	}
}
