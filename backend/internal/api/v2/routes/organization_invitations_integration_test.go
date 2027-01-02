// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestOrganizationInvitationCreation(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := setupScopedTokens(t)
	sfx := uuid.NewString()
	orgB := models.Organization{Name: "invites-" + sfx}
	create := func(t *testing.T, row any) {
		t.Helper()
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
	create(t, &orgB)
	ownersB := models.Team{OrganizationID: orgB.ID, Name: models.TeamNameOwners}
	create(t, &ownersB)
	create(t, &models.OrganizationMember{OrganizationID: orgB.ID, UserID: f.owner.ID})
	create(t, &models.TeamMember{TeamID: ownersB.ID, UserID: f.owner.ID})
	var owners models.Team
	if err := f.h.db.First(&owners, "organization_id = ? AND name = ?", f.org.ID, models.TeamNameOwners).Error; err != nil {
		t.Fatal(err)
	}
	invite := func(t *testing.T, token, org, email string, teams ...models.Team) *httptest.ResponseRecorder {
		t.Helper()
		doc := document("organization-memberships", map[string]any{"email": email})
		if len(teams) > 0 {
			refs := make([]map[string]string, 0, len(teams))
			for _, team := range teams {
				refs = append(refs, map[string]string{"id": team.ID.String(), "type": "teams"})
			}
			doc["data"].(map[string]any)["relationships"] = map[string]any{"teams": map[string]any{"data": refs}}
		}
		return f.do(t, token, http.MethodPost, "/api/v2/organizations/"+org+"/organization-memberships", doc)
	}
	read := func(t *testing.T, rec *httptest.ResponseRecorder) handlers.OrgMembershipResource {
		t.Helper()
		if rec.Code != http.StatusCreated {
			t.Fatalf("invite = %d, want 201: %s", rec.Code, rec.Body)
		}
		var doc struct {
			Data handlers.OrgMembershipResource
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Data.Relationships == nil {
			t.Fatalf("missing relationships: %s", rec.Body)
		}
		return doc.Data
	}

	t.Run("same answer with and without an account", func(t *testing.T) {
		email := "Invite-" + sfx + "@test.local"
		before := read(t, invite(t, f.h.token, f.org.Name, email))
		user := models.User{ZitadelSubject: "account-" + sfx, Email: email, Name: "Private Name", Username: "private-name"}
		create(t, &user)
		after := read(t, invite(t, f.h.token, orgB.Name, email))
		for _, data := range []*handlers.OrgMembershipResource{&before, &after} {
			if data.Attributes.Email != email {
				t.Errorf("response email = %q, want %q", data.Attributes.Email, email)
			}
			if data.Relationships.User.Data.ID == user.ID.String() {
				t.Error("response exposed the account as the invited user")
			}
			data.ID, data.Attributes.CreatedAt = "", ""
			data.Relationships.User.Data.ID, data.Relationships.Organization.Data.ID = "", ""
		}
		if diff := cmp.Diff(before, after); diff != "" {
			t.Errorf("response changed when the account existed (-before +after):\n%s", diff)
		}
	})

	t.Run("pending owners assignment grants no access", func(t *testing.T) {
		user := models.User{ZitadelSubject: "pending-" + sfx, Email: "pending-" + sfx + "@test.local"}
		create(t, &user)
		data := read(t, invite(t, f.h.token, f.org.Name, user.Email, owners))
		raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(f.h.db), auth.DefaultSessionLimits, time.Now).
			Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + sfx, Email: user.Email})
		if err != nil {
			t.Fatal(err)
		}
		get := func(path string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
			browserHeaders(req)
			rec := httptest.NewRecorder()
			f.h.router.ServeHTTP(rec, req)
			return rec
		}
		list := get("/api/v2/organizations")
		var doc struct{ Data []struct{ ID string } }
		if err := json.Unmarshal(list.Body.Bytes(), &doc); err != nil || list.Code != http.StatusOK {
			t.Fatalf("listing organizations: %d %s (%v)", list.Code, list.Body, err)
		}
		for _, org := range doc.Data {
			if org.ID == f.org.Name {
				t.Errorf("organization %s visible before acceptance", org.ID)
			}
		}
		if rec := get("/api/v2/workspaces/" + f.wsInP.ID); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
			t.Errorf("reading workspace = %d, want 403 or 404: %s", rec.Code, rec.Body)
		}
		var assignments int64
		if err := f.h.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", owners.ID, data.Relationships.User.Data.ID).Count(&assignments).Error; err != nil {
			t.Fatal(err)
		}
		if data.Attributes.Status != "invited" || assignments != 1 {
			t.Errorf("status = %q, owners assignments = %d, want invited and one assignment", data.Attributes.Status, assignments)
		}
	})

	t.Run("a pending owner cannot replace the last active owner", func(t *testing.T) {
		read(t, invite(t, f.h.token, orgB.Name, "next-owner-"+sfx+"@test.local", ownersB))
		member, err := repository.NewOrganizationRepository(f.h.db).GetMember(orgB.ID, f.owner.ID)
		if err != nil {
			t.Fatal(err)
		}
		rec := f.do(t, f.h.token, http.MethodDelete, "/api/v2/organization-memberships/"+member.ID.String(), nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("removing the only active owner = %d, want 422: %s", rec.Code, rec.Body)
		}
	})

	t.Run("membership manager permissions", func(t *testing.T) {
		manager := models.User{ZitadelSubject: "manager-" + sfx, Email: "manager-" + sfx + "@test.local"}
		team := models.Team{OrganizationID: f.org.ID, Name: "invite-managers-" + sfx, Visibility: "organization"}
		create(t, &manager)
		create(t, &team)
		create(t, &models.OrganizationMember{OrganizationID: f.org.ID, UserID: manager.ID})
		create(t, &models.TeamMember{TeamID: team.ID, UserID: manager.ID})
		create(t, &models.TeamOrganizationAccess{TeamID: team.ID, ManageMembership: true, AccessSecretTeams: true})
		_, token, err := f.keys.CreateUserToken(manager.ID, "invitation-manager", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Run("cannot withdraw an invitation assigned to owners", func(t *testing.T) {
			data := read(t, invite(t, f.h.token, f.org.Name, "owner-invite-"+sfx+"@test.local", owners))
			path := "/api/v2/organization-memberships/" + data.ID
			rec := f.do(t, token, http.MethodDelete, path, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("withdrawing an owners invitation as a membership manager = %d, want 403: %s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "withdraw an invitation to the owners team") {
				t.Errorf("the refusal does not name the invitation: %s", rec.Body)
			}
			var assignments int64
			if err := f.h.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", owners.ID, data.Relationships.User.Data.ID).Count(&assignments).Error; err != nil {
				t.Fatal(err)
			}
			if assignments != 1 {
				t.Errorf("owners assignments after refused withdrawal = %d, want 1", assignments)
			}
			rec = f.do(t, f.h.token, http.MethodDelete, path, nil)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("withdrawing an owners invitation as an owner = %d, want 204: %s", rec.Code, rec.Body)
			}
		})
		counts := func(t *testing.T) [3]int64 {
			t.Helper()
			var n [3]int64
			for i, model := range []any{&models.User{}, &models.OrganizationMember{}, &models.TeamMember{}} {
				if err := f.h.db.Model(model).Count(&n[i]).Error; err != nil {
					t.Fatal(err)
				}
			}
			return n
		}
		for _, tc := range []struct {
			name, token string
			teams       []models.Team
			status      int
		}{
			{"owners permission", token, []models.Team{team, owners}, http.StatusForbidden},
			{"other organization", f.h.token, []models.Team{owners, ownersB}, http.StatusUnprocessableEntity},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := counts(t)
				rec := invite(t, tc.token, f.org.Name, uuid.NewString()+"@test.local", tc.teams...)
				if rec.Code != tc.status {
					t.Errorf("invite = %d, want %d: %s", rec.Code, tc.status, rec.Body)
				}
				if after := counts(t); after != before {
					t.Errorf("user, membership and team counts changed from %v to %v", before, after)
				}
			})
		}
	})

	t.Run("concurrent duplicate", func(t *testing.T) {
		for i := range 8 {
			email := fmt.Sprintf("race-%s-%d@test.local", sfx, i)
			start := make(chan struct{})
			results := make(chan int, 2)
			for range 2 {
				go func() {
					<-start
					results <- invite(t, f.h.token, f.org.Name, email).Code
				}()
			}
			close(start)
			a, b := <-results, <-results
			if min(a, b) != http.StatusCreated || max(a, b) != http.StatusConflict {
				t.Fatalf("round %d = %d, %d, want 201 and 409", i, a, b)
			}
		}
	})
}

// TestGoldenOrganizationInvitationWrite records the invitation case with a database-backed user
// token. The invitation does not contact the identity provider or object storage.
func TestGoldenOrganizationInvitationWrite(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	recordDatabaseWriteFixture(t, setupGoldenHarness(t), organizationInvitationWrite, nil)
}

func recordDatabaseWriteFixture(t *testing.T, h *goldenHarness, wc writeCase, identity *identityNormaliser) {
	t.Helper()
	binds := observeBinds(t)
	responses := observeResponseTypes(t)
	method, path, _ := strings.Cut(wc.route, " ")
	w := &writeRun{t: t, db: h.db, router: h.router, token: h.token, resolve: h}
	req := wc.prepare(t, w)
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	value := responses.take(rec.Body.Bytes())
	if !wc.accepts(rec.Code) {
		t.Fatalf("%s recorded status %d: %s", wc.route, rec.Code, rec.Body)
	}
	request, err := describeRequest(req, body, binds.bound(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := describeResponse(rec.Body.Bytes(), nil, nil, identity)
	if err != nil {
		t.Fatal(err)
	}
	saveOrCompare(t, writeFixture{
		Method: method, Path: path, Status: rec.Code, Request: request, Response: response,
		Credential:        credentialOf(req, w.token),
		ResponseNullTypes: responseNullTypes(t, response, value),
	})
}

const accountInvitationsPath = "/api/v2/account/organization-invitations"

func TestAccountOrganizationInvitations(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)
	repo := repository.NewOrganizationRepository(f.db)
	raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(f.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: f.outsider.ID, ZitadelSubject: f.outsider.ZitadelSubject, ZitadelSID: "invitation-" + f.outsider.ID.String(), Email: f.outsider.Email})
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: auth.SessionCookieName, Value: raw}

	send := func(t *testing.T, method, path, token string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		if cookie != nil {
			browserHeaders(req)
			req.AddCookie(cookie)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		return rec
	}
	expect := func(t *testing.T, rec *httptest.ResponseRecorder, status int) {
		t.Helper()
		if rec.Code != status {
			t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body)
		}
	}
	invite := func(t *testing.T, email string) handlers.OrgMembershipResource {
		t.Helper()
		rec := send(t, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/organization-memberships", f.tokens["owner-user"], nil,
			document("organization-memberships", map[string]any{"email": email}))
		expect(t, rec, http.StatusCreated)
		var doc struct {
			Data handlers.OrgMembershipResource
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Data
	}
	rows := func(t *testing.T, cookie *http.Cookie) []struct {
		ID, Type   string
		Attributes map[string]string
	} {
		t.Helper()
		rec := send(t, http.MethodGet, accountInvitationsPath, "", cookie, nil)
		expect(t, rec, http.StatusOK)
		var doc struct {
			Data []struct {
				ID, Type   string
				Attributes map[string]string
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Data
	}
	action := func(id, verb string) string { return accountInvitationsPath + "/" + id + "/actions/" + verb }
	checkAudit := func(t *testing.T, verb, id string) {
		t.Helper()
		writer := writerFixture{db: f.db}
		events := writer.events(t, "resource_ref = ?", id)
		if len(events) != 1 || events[0].Action != "organization_membership."+verb ||
			str(events[0].UserID) != f.outsider.ID.String() || events[0].ChainScope != "org:"+f.orgA.ID.String() {
			t.Fatalf("audit events for %s: %+v", id, events)
		}
	}
	create := func(t *testing.T, obj any) {
		t.Helper()
		if err := f.db.Create(obj).Error; err != nil {
			t.Fatalf("creating %T: %v", obj, err)
		}
	}

	t.Run("list and accept with mixed case and a prior synced membership", func(t *testing.T) {
		pending := invite(t, strings.ToUpper(f.outsider.Email))
		var team models.Team
		if err := f.db.Take(&team, "organization_id = ? AND name = 'developers'", f.orgA.ID).Error; err != nil {
			t.Fatal(err)
		}
		create(t, &models.TeamMember{TeamID: team.ID, UserID: uuid.MustParse(pending.Relationships.User.Data.ID)})
		synced := models.OrganizationMember{OrganizationID: f.orgA.ID, UserID: f.outsider.ID}
		create(t, &synced)

		t.Cleanup(func() {
			f.db.Delete(&models.TeamMember{}, "team_id = ? AND user_id IN ?", team.ID, []uuid.UUID{f.outsider.ID, uuid.MustParse(pending.Relationships.User.Data.ID)})
			f.db.Delete(&models.OrganizationMember{}, "id IN ?", []uuid.UUID{synced.ID, uuid.MustParse(pending.ID)})
		})

		got := rows(t, session)
		if len(got) != 1 || got[0].ID != pending.ID || got[0].Type != "organization-invitations" ||
			got[0].Attributes["organization-name"] != f.orgA.Name || got[0].Attributes["created-at"] == "" || len(got[0].Attributes) != 2 {
			t.Fatalf("invitation list = %+v, want the pending invitation", got)
		}
		rec := send(t, http.MethodPost, action(pending.ID, "accept"), "", session, nil)
		expect(t, rec, http.StatusOK)
		var doc struct {
			Data handlers.OrgMembershipResource
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Data.ID != pending.ID || doc.Data.Attributes.Status != "active" ||
			doc.Data.Attributes.CreatedAt != pending.Attributes.CreatedAt || doc.Data.Relationships.User.Data.ID != f.outsider.ID.String() {
			t.Fatalf("accept response = %s", rec.Body)
		}
		member, err := repo.GetMember(f.orgA.ID, f.outsider.ID)
		if err != nil || member.ID.String() != pending.ID {
			t.Fatalf("stored membership after accept = %v, %v", member, err)
		}
		if ownerTeams, err := repository.NewTeamRepository(f.db).GetTeamsByUserID(f.outsider.ID, f.orgA.ID); err != nil || len(ownerTeams) != 1 || ownerTeams[0].ID != team.ID {
			t.Fatalf("teams after acceptance = %v, %v", ownerTeams, err)
		}
		checkAudit(t, "accepted", pending.ID)
	})

	t.Run("wrong address and API tokens", func(t *testing.T) {
		pending := invite(t, f.outsider.Email)
		if got := rows(t, f.sessions["admin"]); len(got) != 0 {
			t.Fatalf("another address saw %v", got)
		}
		expect(t, send(t, http.MethodGet, accountInvitationsPath, f.tokens["outsider-user"], nil, nil), http.StatusForbidden)
		for _, verb := range []string{"accept", "decline"} {
			path := action(pending.ID, verb)
			expect(t, send(t, http.MethodPost, path, "", f.sessions["admin"], nil), http.StatusNotFound)
			expect(t, send(t, http.MethodPost, path, f.tokens["outsider-user"], nil, nil), http.StatusForbidden)
		}
		if got := rows(t, session); len(got) != 1 || got[0].ID != pending.ID {
			t.Fatalf("refused requests changed the invitation list: %v", got)
		}
		expect(t, send(t, http.MethodPost, action(pending.ID, "decline"), "", session, nil), http.StatusNoContent)
		checkAudit(t, "declined", pending.ID)
		verdict, err := audittest.Verify(f.af, f.name, "public", audittest.App, "org:"+f.orgA.ID.String())
		if err != nil || verdict.Verdict != "intact" {
			t.Fatalf("invitation event chain = %+v, %v", verdict, err)
		}
		replacement := invite(t, f.outsider.Email)
		if replacement.ID == pending.ID {
			t.Fatal("declining left the old membership in place")
		}
		expect(t, send(t, http.MethodDelete, "/api/v2/organization-memberships/"+replacement.ID, f.tokens["owner-user"], nil, nil), http.StatusNoContent)
	})

	t.Run("withdraw and invite again", func(t *testing.T) {
		email := "withdraw-" + f.orgA.Name + "@test.local"
		pending := invite(t, email)
		team := models.Team{OrganizationID: f.orgA.ID, Name: "withdraw"}
		create(t, &team)
		placeholder := uuid.MustParse(pending.Relationships.User.Data.ID)
		create(t, &models.TeamMember{TeamID: team.ID, UserID: placeholder})
		expect(t, send(t, http.MethodDelete, "/api/v2/organization-memberships/"+pending.ID, f.tokens["owner-user"], nil, nil), http.StatusNoContent)
		var count int64
		if err := f.db.Model(&models.User{}).Where("id = ?", placeholder).Count(&count).Error; err != nil || count != 0 {
			t.Errorf("withdrawn invitation left %d placeholder rows: %v", count, err)
		}
		if err := f.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", team.ID, placeholder).Count(&count).Error; err != nil || count != 0 {
			t.Errorf("withdrawn invitation left %d team assignments: %v", count, err)
		}
		writer := writerFixture{db: f.db}
		if events := writer.events(t, "resource_ref = ?", pending.ID); len(events) != 0 {
			t.Errorf("withdrawal recorded an invitation action: %+v", events)
		}

		_ = invite(t, email)
	})

	t.Run("shared legacy placeholder", func(t *testing.T) {
		pending, err := repo.CreateInvitation(t.Context(), f.orgB.ID, f.outsider.Email, nil)
		if err != nil {
			t.Fatal(err)
		}
		other := models.OrganizationMember{OrganizationID: f.orgA.ID, UserID: pending.UserID}
		create(t, &other)
		expect(t, send(t, http.MethodPost, action(pending.ID.String(), "accept"), "", session, nil), http.StatusOK)
		got := rows(t, session)
		if len(got) != 1 || got[0].ID != other.ID.String() {
			t.Fatalf("accepting one shared invitation left %+v", got)
		}
	})
}

var accountInvitationWrites = []writeCase{
	{route: "GET " + accountInvitationsPath, prepare: accountInvitationFixture(http.MethodGet, "list")},
	{route: "POST " + accountInvitationsPath + "/:id/actions/accept", prepare: accountInvitationFixture(http.MethodPost, "accept")},
	{route: "POST " + accountInvitationsPath + "/:id/actions/decline", prepare: accountInvitationFixture(http.MethodPost, "decline")},
}

func init() {
	registerWriteCases(accountInvitationWrites...)
}

func accountInvitationFixture(method, action string) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		t.Helper()
		email := "golden-invitation-" + action + "@example.test"
		user := models.User{ZitadelSubject: "golden-invitation-" + action, Email: email}
		if err := w.db.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
		repo := repository.NewOrganizationRepository(w.db)
		org, err := repo.GetByName(w.org())
		if err != nil {
			t.Fatal(err)
		}
		invitation, err := repo.CreateInvitation(t.Context(), org.ID, email, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(w.db), auth.DefaultSessionLimits, time.Now).
			Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "invitation-" + user.ID.String(), Email: user.Email})
		if err != nil {
			t.Fatal(err)
		}
		path := accountInvitationsPath
		if method == http.MethodPost {
			path += "/" + invitation.ID.String() + "/actions/" + action
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
		return browserHeaders(req)
	}
}

func TestGoldenAccountInvitationWrites(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	h := setupGoldenHarness(t)
	for _, wc := range accountInvitationWrites {
		t.Run(wc.route, func(t *testing.T) {
			recordDatabaseWriteFixture(t, h, wc, nil)
		})
	}
}

func TestOrganizationInvitationRacesWithSSO(t *testing.T) {
	for _, postFirst := range []bool{false, true} {
		name := "sync takes the organization lock first"
		if postFirst {
			name = "POST takes the organization lock first"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("STORAGE_BACKEND", "disabled")
			f := setupScopedTokens(t)
			db := f.h.db
			user := models.User{ZitadelSubject: "sso-race", Email: "sso-race@example.test"}
			group := "sso-race"
			team := models.Team{OrganizationID: f.org.ID, Name: "sso-race", SSOTeamID: &group}
			for _, row := range []any{&user, &team} {
				if err := db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := repository.NewSSOGroupRepository(db).SetTeamProvider(team.ID, "provider"); err != nil {
				t.Fatal(err)
			}

			// Hold the first transaction just before insertion, after its duplicate check
			// (POST) or after it locked the organization (sync).
			holder := make(chan int, 1)
			release := make(chan struct{})
			releaseHolder := sync.OnceFunc(func() { close(release) })
			var writers sync.WaitGroup
			defer func() {
				releaseHolder()
				writers.Wait()
			}()
			if err := db.Callback().Create().Before("gorm:create").Register("test:pause_membership_race", func(tx *gorm.DB) {
				switch row := tx.Statement.Dest.(type) {
				case *models.User:
					if !postFirst || !strings.EqualFold(row.Email, user.Email) || !strings.HasPrefix(row.ZitadelSubject, "invited-") {
						return
					}
				case *models.OrganizationMember:
					if postFirst || row.UserID != user.ID {
						return
					}
				default:
					return
				}
				holder <- dbtest.BackendPID(t, tx.Session(&gorm.Session{NewDB: true}))
				<-release
			}); err != nil {
				t.Fatal(err)
			}

			sync := team_sync.NewService(team_sync.Config{Enabled: true}, db, nil, nil)
			applied := make(chan error, 1)
			applyDone := make(chan struct{})
			apply := func() {
				defer close(applyDone)
				_, err := sync.Apply(t.Context(), team_sync.SignIn{
					UserID: user.ID, ChangeDate: time.Now(), IntentID: "membership-race",
					Answer: team_sync.Answer{ProviderID: "provider", Authoritative: true, Groups: []string{group}},
				})
				applied <- err
			}
			posted := make(chan *httptest.ResponseRecorder, 1)
			postDone := make(chan struct{})
			post := func() {
				defer close(postDone)
				posted <- f.do(t, f.h.token, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/organization-memberships",
					document("organization-memberships", map[string]any{"email": strings.ToUpper(user.Email)}))
			}

			first, second, secondDone, want := apply, post, postDone, http.StatusConflict
			if postFirst {
				first, second, secondDone, want = post, apply, applyDone, http.StatusCreated
			}
			writers.Go(first)
			var pid int
			select {
			case pid = <-holder:
			case <-time.After(5 * time.Second):
				t.Fatal("first writer did not reach the insertion barrier")
			}
			writers.Go(second)
			dbtest.WaitUntilBlocked(t, db, pid, secondDone)
			// Unblock the callback and wait for both writers before checking persistent state.
			releaseHolder()
			select {
			case rec := <-posted:
				if rec.Code != want {
					t.Fatalf("membership POST = %d, want %d: %s", rec.Code, want, rec.Body)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("membership POST did not return")
			}
			select {
			case err := <-applied:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("SSO apply did not return")
			}
			var subjects []string
			if err := db.Table("organization_members AS m").Joins("JOIN users u ON u.id = m.user_id").
				Where("m.organization_id = ? AND LOWER(u.email) = LOWER(?)", f.org.ID, user.Email).
				Order("u.zitadel_subject").Pluck("u.zitadel_subject", &subjects).Error; err != nil {
				t.Fatal(err)
			}
			if postFirst {
				if len(subjects) != 2 || !strings.HasPrefix(subjects[0], "invited-") || subjects[1] != user.ZitadelSubject {
					t.Fatalf("want the pending invitation and SSO membership, got %v", subjects)
				}
			} else if !slices.Equal(subjects, []string{user.ZitadelSubject}) {
				t.Fatalf("want only the SSO membership, got %v", subjects)
			}
		})
	}
}

func TestOrganizationMembershipIncludesTeamSSOProvider(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := setupScopedTokens(t)
	db := f.h.db
	mapped := models.Team{OrganizationID: f.org.ID, Name: "mapped-team"}
	unmapped := models.Team{OrganizationID: f.org.ID, Name: "unmapped-team"}
	for _, team := range []*models.Team{&mapped, &unmapped} {
		if err := db.Create(team).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.TeamMember{TeamID: team.ID, UserID: f.owner.ID}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := repository.NewSSOGroupRepository(db).SetTeamProvider(mapped.ID, "provider"); err != nil {
		t.Fatal(err)
	}
	member, err := repository.NewOrganizationRepository(db).GetMember(f.org.ID, f.owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/v2/organizations/" + f.org.Name + "/organization-memberships",
		"/api/v2/organization-memberships/" + member.ID.String(),
	} {
		t.Run(path, func(t *testing.T) {
			rec := f.do(t, f.h.token, http.MethodGet, path, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
			}
			var doc struct {
				Included []struct {
					ID         string
					Type       string
					Attributes map[string]any
				}
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{mapped.ID.String(): "provider", unmapped.ID.String(): nil}
			for _, included := range doc.Included {
				if expected, ok := want[included.ID]; ok && included.Type == "teams" {
					if got, present := included.Attributes["sso-provider-id"]; !present || got != expected {
						t.Errorf("team %s sso-provider-id = %v (present = %t), want %v", included.ID, got, present, expected)
					}
					delete(want, included.ID)
				}
			}
			if len(want) != 0 {
				t.Errorf("missing included teams: %v", want)
			}
		})
	}
}
