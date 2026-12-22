// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// The activity routes are org-wall agnostic, because the organization arrives in the query or not
// at all. A token bound to one organization must still read nothing of another, whatever its
// creator belongs to: not through the personal feed, not through recent activity, and not by naming
// another organization in recent activity's filter. A user-bound token is held to each
// organization's user_tokens_enabled policy, as on that organization's own routes.
type tokenBindingFixture struct {
	router           *gin.Engine
	user             *models.User
	orgA, orgB, orgC *models.Organization
}

// The fixture's events are told apart by resource type: one per organization and one about none.
const (
	rowA = "binding-row-a"
	rowB = "binding-row-b"
	rowC = "binding-row-c"
	rowN = "binding-row-none"
)

func setupTokenBindingFixture(t *testing.T) *tokenBindingFixture {
	t.Helper()
	// The activity feeds read the audit tables, so the fixture runs in a copy of the package's
	// migrated audit template (audittest.Run in TestMain), dropped when the test ends.
	af := audittest.New(t)
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	sfx := uuid.NewString()[:8]
	f := &tokenBindingFixture{
		user: &models.User{ID: uuid.New(), ZitadelSubject: "act-bind-" + sfx, Email: "act-bind-" + sfx + "@test.local"},
		orgA: &models.Organization{ID: uuid.New(), Name: "actbind-a-" + sfx},
		orgB: &models.Organization{ID: uuid.New(), Name: "actbind-b-" + sfx},
		// Organization C disables user tokens; the user is a member, not an owner.
		orgC: &models.Organization{ID: uuid.New(), Name: "actbind-c-" + sfx, UserTokensEnabled: new(false)},
	}
	uid := f.user.ID
	seed := []any{
		f.user, f.orgA, f.orgB, f.orgC,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: uid},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgB.ID, UserID: uid},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgC.ID, UserID: uid},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	events := []audittest.EventRow{
		{UserID: &uid, OrganizationID: &f.orgA.ID, Action: "update", ResourceType: rowA},
		{UserID: &uid, OrganizationID: &f.orgB.ID, Action: "update", ResourceType: rowB},
		{UserID: &uid, OrganizationID: &f.orgC.ID, Action: "update", ResourceType: rowC},
		{UserID: &uid, Action: "update", ResourceType: rowN},
	}
	for _, ev := range events {
		if err := audittest.InsertEvent(af, name, "public", audittest.App, ev); err != nil {
			t.Fatalf("seed event %s: %v", ev.ResourceType, err)
		}
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	h := NewActivityHandlerV2(activity.NewService(repository.NewAuditLogRepository(db)), auth.NewService(repository.NewUserRepository(db)), orgRepo,
		repository.NewWorkspaceRepository(db), projectRepo, middleware.NewDBOrgResolver(db),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo))

	gin.SetMode(gin.TestMode)
	router := gin.New()
	// X-Test-Token-Org authenticates as an organization-bound key of the user, bound to that
	// organization, the way the API's API key authentication sets it (auth.Service). X-Test-Token-User
	// authenticates as a user-bound key of the user. Without either the caller is the user's browser
	// session.
	router.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		if v := c.GetHeader("X-Test-Token-Org"); v != "" {
			bound := uuid.MustParse(v)
			key := &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindOrg, OrganizationID: &bound, UserID: &uid}
			c.Set("auth_method", "api_key")
			c.Set("api_key_id", key.ID)
			c.Set("api_key", key)
			c.Set("token_kind", key.Kind)
			c.Set("token_org_id", bound)
		}
		if c.GetHeader("X-Test-Token-User") != "" {
			key := &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindUser, UserID: &uid}
			c.Set("auth_method", "api_key")
			c.Set("api_key_id", key.ID)
			c.Set("api_key", key)
			c.Set("token_kind", key.Kind)
		}
		c.Next()
	})
	router.GET("/activities", h.ListActivities)
	router.GET("/activities/recent", h.GetRecentActivities)
	f.router = router
	return f
}

// feed returns the status and the fixture's rows the response lists, sorted.
func (f *tokenBindingFixture) feed(t *testing.T, path string, boundTo *models.Organization) (int, []string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if boundTo != nil {
		req.Header.Set("X-Test-Token-Org", boundTo.ID.String())
	}
	return f.serve(t, req)
}

// userTokenFeed is feed for the user's user-bound key.
func (f *tokenBindingFixture) userTokenFeed(t *testing.T, path string) (int, []string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	req.Header.Set("X-Test-Token-User", "1")
	return f.serve(t, req)
}

func (f *tokenBindingFixture) serve(t *testing.T, req *http.Request) (int, []string) {
	t.Helper()
	path := req.URL.String()
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var doc struct {
		Data []struct {
			Attributes struct {
				ResourceType string `json:"resource_type"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s: decode: %v", path, err)
	}
	ours := map[string]bool{rowA: true, rowB: true, rowC: true, rowN: true}
	var rows []string
	for _, d := range doc.Data {
		if ours[d.Attributes.ResourceType] {
			rows = append(rows, d.Attributes.ResourceType)
		}
	}
	sort.Strings(rows)
	return rec.Code, rows
}

func sorted(rows ...string) []string {
	sort.Strings(rows)
	return rows
}

// TestActivitiesTokenBinding runs its checks against one fixture, because each fixture copies a whole
// database and none of the checks writes.
func TestActivitiesTokenBinding(t *testing.T) {
	f := setupTokenBindingFixture(t)
	for _, tc := range []struct {
		name string
		run  func(*testing.T, *tokenBindingFixture)
	}{
		{"OrgBoundTokenReadsOnlyItsOrganization", testActivities_OrgBoundTokenReadsOnlyItsOrganization},
		{"UserTokenHonoursOrganizationTokenPolicy", testActivities_UserTokenHonoursOrganizationTokenPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, f) })
	}
}

func testActivities_OrgBoundTokenReadsOnlyItsOrganization(t *testing.T, f *tokenBindingFixture) {
	// Positive control: the same person in a browser session sees all of their own activity.
	for _, path := range []string{"/activities", "/activities/recent"} {
		code, ids := f.feed(t, path, nil)
		if want := sorted(rowA, rowB, rowC, rowN); code != http.StatusOK || !slices.Equal(ids, want) {
			t.Errorf("session %s = %d %v, want 200 %v", path, code, ids, want)
		}
	}

	// A token bound to organization A sees only the person's activity in A.
	for _, path := range []string{"/activities", "/activities/recent", "/activities/recent?organization_id=" + f.orgA.ID.String()} {
		code, ids := f.feed(t, path, f.orgA)
		if want := sorted(rowA); code != http.StatusOK || !slices.Equal(ids, want) {
			t.Errorf("token bound to A, %s = %d %v, want 200 %v", path, code, ids, want)
		}
	}

	// Naming organization B through a token bound to A is refused, by either route.
	for _, path := range []string{"/activities?organization_id=" + f.orgB.ID.String(), "/activities/recent?organization_id=" + f.orgB.ID.String()} {
		if code, ids := f.feed(t, path, f.orgA); code != http.StatusForbidden {
			t.Errorf("token bound to A, %s = %d %v, want 403", path, code, ids)
		}
	}
}

func testActivities_UserTokenHonoursOrganizationTokenPolicy(t *testing.T, f *tokenBindingFixture) {
	// A user-bound token sees the person's activity everywhere except organization C, which disables
	// user tokens.
	for _, path := range []string{"/activities", "/activities/recent"} {
		code, ids := f.userTokenFeed(t, path)
		if want := sorted(rowA, rowB, rowN); code != http.StatusOK || !slices.Equal(ids, want) {
			t.Errorf("user token, %s = %d %v, want 200 %v", path, code, ids, want)
		}
	}

	// Naming organization C through a user token is refused, by either route.
	for _, path := range []string{"/activities?organization_id=" + f.orgC.ID.String(), "/activities/recent?organization_id=" + f.orgC.ID.String()} {
		if code, ids := f.userTokenFeed(t, path); code != http.StatusForbidden {
			t.Errorf("user token, %s = %d %v, want 403", path, code, ids)
		}
	}
}
