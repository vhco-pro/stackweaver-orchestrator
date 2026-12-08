// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The activity routes are org-wall agnostic, because the organization arrives in the query or not
// at all. A token bound to one organization must still read nothing of another, whatever its
// creator belongs to: not through the personal feed, not through recent activity, and not by naming
// another organization in recent activity's filter. A user-bound token is held to each
// organization's user_tokens_enabled policy, as on that organization's own routes.
type tokenBindingFixture struct {
	router                 *gin.Engine
	user                   *models.User
	orgA, orgB, orgC       *models.Organization
	rowA, rowB, rowC, rowN uuid.UUID
}

func setupTokenBindingFixture(t *testing.T) *tokenBindingFixture {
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
	f := &tokenBindingFixture{
		user: &models.User{ID: uuid.New(), ZitadelSubject: "act-bind-" + sfx, Email: "act-bind-" + sfx + "@test.local"},
		orgA: &models.Organization{ID: uuid.New(), Name: "actbind-a-" + sfx},
		orgB: &models.Organization{ID: uuid.New(), Name: "actbind-b-" + sfx},
		// Organization C disables user tokens; the user is a member, not an owner.
		orgC: &models.Organization{ID: uuid.New(), Name: "actbind-c-" + sfx, UserTokensEnabled: new(false)},
		rowA: uuid.New(), rowB: uuid.New(), rowC: uuid.New(), rowN: uuid.New(),
	}
	uid := f.user.ID
	seed := []any{
		f.user, f.orgA, f.orgB, f.orgC,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: uid},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgB.ID, UserID: uid},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgC.ID, UserID: uid},
		&models.AuditLog{ID: f.rowA, UserID: &uid, OrganizationID: &f.orgA.ID, Action: "update", ResourceType: "organization"},
		&models.AuditLog{ID: f.rowB, UserID: &uid, OrganizationID: &f.orgB.ID, Action: "update", ResourceType: "organization"},
		&models.AuditLog{ID: f.rowC, UserID: &uid, OrganizationID: &f.orgC.ID, Action: "update", ResourceType: "organization"},
		&models.AuditLog{ID: f.rowN, UserID: &uid, Action: "update", ResourceType: "user"},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		db.Where("id IN ?", []uuid.UUID{f.rowA, f.rowB, f.rowC, f.rowN}).Delete(&models.AuditLog{})
		db.Where("organization_id IN ?", []uuid.UUID{f.orgA.ID, f.orgB.ID, f.orgC.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{f.orgA.ID, f.orgB.ID, f.orgC.ID}).Delete(&models.Organization{})
		db.Where("id = ?", uid).Delete(&models.User{})
	})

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

// feed returns the status and the fixture's row ids the response lists, sorted.
func (f *tokenBindingFixture) feed(t *testing.T, path string, boundTo *models.Organization) (int, []uuid.UUID) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if boundTo != nil {
		req.Header.Set("X-Test-Token-Org", boundTo.ID.String())
	}
	return f.serve(t, req)
}

// userTokenFeed is feed for the user's user-bound key.
func (f *tokenBindingFixture) userTokenFeed(t *testing.T, path string) (int, []uuid.UUID) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	req.Header.Set("X-Test-Token-User", "1")
	return f.serve(t, req)
}

func (f *tokenBindingFixture) serve(t *testing.T, req *http.Request) (int, []uuid.UUID) {
	t.Helper()
	path := req.URL.String()
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var doc struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s: decode: %v", path, err)
	}
	ours := map[uuid.UUID]bool{f.rowA: true, f.rowB: true, f.rowC: true, f.rowN: true}
	var ids []uuid.UUID
	for _, d := range doc.Data {
		if id, err := uuid.Parse(d.ID); err == nil && ours[id] {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return rec.Code, ids
}

func sorted(ids ...uuid.UUID) []uuid.UUID {
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	return ids
}

func equalIDs(a, b []uuid.UUID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestActivities_OrgBoundTokenReadsOnlyItsOrganization(t *testing.T) {
	f := setupTokenBindingFixture(t)

	// Positive control: the same person in a browser session sees all of their own activity.
	for _, path := range []string{"/activities", "/activities/recent"} {
		code, ids := f.feed(t, path, nil)
		if want := sorted(f.rowA, f.rowB, f.rowC, f.rowN); code != http.StatusOK || !equalIDs(ids, want) {
			t.Errorf("session %s = %d %v, want 200 %v", path, code, ids, want)
		}
	}

	// A token bound to organization A sees only the person's activity in A.
	for _, path := range []string{"/activities", "/activities/recent", "/activities/recent?organization_id=" + f.orgA.ID.String()} {
		code, ids := f.feed(t, path, f.orgA)
		if want := sorted(f.rowA); code != http.StatusOK || !equalIDs(ids, want) {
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

func TestActivities_UserTokenHonoursOrganizationTokenPolicy(t *testing.T) {
	f := setupTokenBindingFixture(t)

	// A user-bound token sees the person's activity everywhere except organization C, which disables
	// user tokens.
	for _, path := range []string{"/activities", "/activities/recent"} {
		code, ids := f.userTokenFeed(t, path)
		if want := sorted(f.rowA, f.rowB, f.rowN); code != http.StatusOK || !equalIDs(ids, want) {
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
