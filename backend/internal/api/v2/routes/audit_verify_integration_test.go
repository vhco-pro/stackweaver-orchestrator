// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type verifyFixture struct {
	af                                     *audittest.Fixture
	name                                   string
	db                                     *gorm.DB
	router                                 *gin.Engine
	authService                            *auth.Service
	keys                                   *apikey.Service
	orgA, orgB                             *models.Organization
	owner, member, ownerB, admin, outsider *models.User
	tokens                                 map[string]string
	sessions                               map[string]*http.Cookie
}

func newVerifyFixture(t *testing.T, options ...routes.Option) *verifyFixture {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	af := audittest.New(t)
	// A copy of the package's template, migrated once per test process (audittest.Run in TestMain).
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	return seedVerifyFixture(t, &verifyFixture{af: af, name: name, db: db}, options...)
}

func newTwoRoleVerifyFixture(t *testing.T) *verifyFixture {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	f := audittest.New(t)
	name := f.TwoRoleDatabase(true)
	dsn, err := f.DSN(name, audittest.Migration)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema.MigrationPreflightSearchPath)
	u.RawQuery = q.Encode()
	migration, err := dbtest.Open(t, u.String(), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := f.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Migrate(t.Context(), migration, schema.Options{
		TwoRole: &schema.TwoRole{MigrationLogin: name + "_mig", Runtime: runtime},
	}); err != nil {
		t.Fatal(err)
	}
	return seedVerifyFixture(t, &verifyFixture{af: f, name: name, db: runtime}, routes.WithAuditProtection(handlers.AuditProtectionTwoRole))
}

func seedVerifyFixture(t *testing.T, f *verifyFixture, options ...routes.Option) *verifyFixture {
	t.Helper()
	db := f.db
	f.tokens = map[string]string{}
	f.sessions = map[string]*http.Cookie{}
	sfx := uuid.NewString()[:8]
	f.orgA = &models.Organization{ID: uuid.New(), Name: "ver-a-" + sfx, Email: "a-" + sfx + "@test.local"}
	f.orgB = &models.Organization{ID: uuid.New(), Name: "ver-b-" + sfx, Email: "b-" + sfx + "@test.local"}
	mk := func(role string) *models.User {
		return &models.User{ID: uuid.New(), ZitadelSubject: "ver-" + role + "-" + sfx, Email: role + "-" + sfx + "@test.local"}
	}
	f.owner, f.member, f.ownerB, f.admin, f.outsider = mk("owner"), mk("member"), mk("ownerb"), mk("admin"), mk("outsider")
	ownersA := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "owners"}
	ownersB := &models.Team{ID: uuid.New(), OrganizationID: f.orgB.ID, Name: "owners"}
	devs := &models.Team{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "developers"}
	for _, obj := range []any{
		f.orgA, f.orgB, f.owner, f.member, f.ownerB, f.admin, f.outsider, ownersA, ownersB, devs,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: f.owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: f.member.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgB.ID, UserID: f.ownerB.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersA.ID, UserID: f.owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersB.ID, UserID: f.ownerB.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: devs.ID, UserID: f.member.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	users := repository.NewUserRepository(db)
	if _, err := users.SetPlatformAdmin(f.admin.ID, true, false); err != nil {
		t.Fatal(err)
	}
	f.keys = apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	mint := func(label string, fn func() (*models.APIKey, string, error)) {
		t.Helper()
		_, tok, err := fn()
		if err != nil {
			t.Fatalf("mint %s: %v", label, err)
		}
		f.tokens[label] = tok
	}
	mint("owner-user", func() (*models.APIKey, string, error) { return f.keys.CreateUserToken(f.owner.ID, "o", nil) })
	mint("member-user", func() (*models.APIKey, string, error) { return f.keys.CreateUserToken(f.member.ID, "m", nil) })
	mint("admin-platform", func() (*models.APIKey, string, error) {
		return f.keys.CreateUserTokenWithScopes(f.admin.ID, "p", nil, []string{"platform:admin"})
	})
	mint("outsider-user", func() (*models.APIKey, string, error) { return f.keys.CreateUserToken(f.outsider.ID, "x", nil) })
	mint("organization", func() (*models.APIKey, string, error) {
		return f.keys.CreateOrganizationToken(f.owner.ID, f.orgA.ID, nil)
	})
	mint("team", func() (*models.APIKey, string, error) {
		return f.keys.CreateTeamToken(f.owner.ID, ownersA.ID, f.orgA.ID, nil)
	})
	mint("audit-trail", func() (*models.APIKey, string, error) {
		return f.keys.CreateAuditTrailToken(f.owner.ID, f.orgA.ID, nil)
	})
	mint("job", func() (*models.APIKey, string, error) {
		return f.keys.CreateJobToken(f.orgA.ID, nil, apikey.JobPrincipal{Kind: models.JobTypeAnsibleJob, JobID: uuid.NewString(), RunnerID: uuid.New(), Attempt: 1}, time.Now().Add(time.Hour))
	})
	mint("revoked-job", func() (*models.APIKey, string, error) {
		return f.keys.CreateJobToken(f.orgA.ID, nil, apikey.JobPrincipal{Kind: models.JobTypeAnsibleJob, JobID: uuid.NewString(), RunnerID: uuid.New(), Attempt: 1}, time.Now().Add(-time.Minute))
	})

	f.authService = auth.NewService(users)
	f.authService.SetAPIKeyService(f.keys)
	ss := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	f.authService.SetBrowserSessions(ss)
	for role, u := range map[string]*models.User{
		"owner": f.owner, "member": f.member, "ownerB": f.ownerB, "admin": f.admin, "outsider": f.outsider,
	} {
		raw, _, err := ss.Start(&models.BrowserSession{UserID: u.ID, ZitadelSubject: u.ZitadelSubject, ZitadelSID: "sid-" + role + "-" + sfx, Email: u.Email})
		if err != nil {
			t.Fatalf("session %s: %v", role, err)
		}
		f.sessions[role] = &http.Cookie{Name: auth.SessionCookieName, Value: raw}
	}
	gin.SetMode(gin.TestMode)
	f.router = buildHarnessRouterWithExchange(t, db, f.authService, identityFromEnv(), nil, fixtureExchangeClient(t), options...)
	return f
}

type verifyResult struct {
	code    int
	id      string
	verdict string
	seq     any
	through any
	body    string
}

func (f *verifyFixture) post(t *testing.T, router http.Handler, path, token string, session *http.Cookie) verifyResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != nil {
		req.AddCookie(session)
		browserHeaders(req)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	r := verifyResult{code: w.Code, body: w.Body.String()}
	var doc struct {
		Data struct {
			ID         string         `json:"id"`
			Type       string         `json:"type"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(w.Body.Bytes(), &doc) == nil && doc.Data.Type == "audit-verifications" {
		r.id, r.verdict = doc.Data.ID, doc.Data.Attributes["verdict"].(string)
		r.seq, r.through = doc.Data.Attributes["seq"], doc.Data.Attributes["checked-through"]
	}
	return r
}

func isInteger(v any) bool {
	f, ok := v.(float64)
	return ok && f == float64(int64(f))
}

// TestAuditVerifyRoutes proves AC-08: who may verify which chain, the responses' shape and the platform
// route's chain parameter. The verification budget and its deadline are proved through the API's own
// configuration and server assembly, by TestAuditVerifyBudget in backend/cmd/api.
func TestAuditVerifyRoutes(t *testing.T) {
	f := newVerifyFixture(t)
	orgPath := "/api/v2/organizations/" + f.orgA.Name + "/audit-events/actions/verify"
	unknownPath := "/api/v2/organizations/no-such-" + uuid.NewString()[:8] + "/audit-events/actions/verify"
	platformPath := "/api/v2/admin/audit-events/actions/verify"

	t.Run("the organization route", func(t *testing.T) {
		r := f.post(t, f.router, orgPath, "", f.sessions["owner"])
		if r.code != http.StatusOK || r.id != "org:"+f.orgA.ID.String() || !isInteger(r.seq) || !isInteger(r.through) {
			t.Fatalf("owner session: %+v", r)
		}
		for role, want := range map[string]int{"member": http.StatusForbidden, "ownerB": http.StatusForbidden} {
			if r := f.post(t, f.router, orgPath, "", f.sessions[role]); r.code != want {
				t.Fatalf("%s session: %d, want %d", role, r.code, want)
			}
		}
		if r := f.post(t, f.router, unknownPath, "", f.sessions["owner"]); r.code != http.StatusNotFound {
			t.Fatalf("session, unknown organization: %d", r.code)
		}
		for _, kind := range []string{"owner-user", "member-user", "organization", "team", "job"} {
			if r := f.post(t, f.router, orgPath, f.tokens[kind], nil); r.code != http.StatusForbidden {
				t.Fatalf("%s token, known organization: %d, want 403 (%s)", kind, r.code, r.body)
			}
			// A job token is refused before the organization is looked up.
			want := http.StatusNotFound
			if kind == "job" {
				want = http.StatusForbidden
			}
			if r := f.post(t, f.router, unknownPath, f.tokens[kind], nil); r.code != want {
				t.Fatalf("%s token, unknown organization: %d, want %d (%s)", kind, r.code, want, r.body)
			}
		}
		for _, path := range []string{orgPath, unknownPath} {
			if r := f.post(t, f.router, path, f.tokens["audit-trail"], nil); r.code != http.StatusForbidden {
				t.Fatalf("audit trail token on the verification route: %d, want 403", r.code)
			}
		}
		if r := f.post(t, f.router, orgPath, "", nil); r.code != http.StatusUnauthorized {
			t.Fatalf("no credential: %d", r.code)
		}
		if r := f.post(t, f.router, orgPath, f.tokens["revoked-job"], nil); r.code != http.StatusForbidden || !strings.Contains(r.body, "job-token-revoked") {
			t.Fatalf("revoked job token: %d %s", r.code, r.body)
		}
	})

	t.Run("the platform route", func(t *testing.T) {
		for _, caller := range []struct {
			label   string
			token   string
			session *http.Cookie
		}{{"admin session", "", f.sessions["admin"]}, {"platform:admin token", f.tokens["admin-platform"], nil}} {
			r := f.post(t, f.router, platformPath, caller.token, caller.session)
			if r.code != http.StatusOK || r.id != "platform" || !isInteger(r.seq) || !isInteger(r.through) {
				t.Fatalf("%s: %+v", caller.label, r)
			}
		}
		for _, bad := range []string{"", "org:", "org:not-a-uuid", "bogus"} {
			if r := f.post(t, f.router, platformPath+"?chain="+bad, f.tokens["admin-platform"], nil); r.code != http.StatusBadRequest {
				t.Fatalf("chain=%q: %d", bad, r.code)
			}
		}
		for _, kind := range []string{"outsider-user", "owner-user", "organization"} {
			if r := f.post(t, f.router, platformPath+"?chain=org:"+f.orgA.ID.String(), f.tokens[kind], nil); r.code != http.StatusNotFound {
				t.Fatalf("%s token: %d, want 404", kind, r.code)
			}
		}
		if r := f.post(t, f.router, platformPath, "", nil); r.code != http.StatusUnauthorized {
			t.Fatalf("no credential: %d", r.code)
		}
		if r := f.post(t, f.router, platformPath, f.tokens["revoked-job"], nil); r.code != http.StatusForbidden || !strings.Contains(r.body, "job-token-revoked") {
			t.Fatalf("revoked job token: %d %s", r.code, r.body)
		}

		// A deleted organization's chain stays verifiable, its delete event included.
		gone := &models.Organization{ID: uuid.New(), Name: "ver-gone-" + uuid.NewString()[:8], Email: "gone@test.local"}
		owners := &models.Team{ID: uuid.New(), OrganizationID: gone.ID, Name: "owners"}
		for _, obj := range []any{
			gone, owners,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: gone.ID, UserID: f.owner.ID},
			&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: f.owner.ID},
		} {
			if err := f.db.Create(obj).Error; err != nil {
				t.Fatal(err)
			}
		}
		del := httptest.NewRequest(http.MethodDelete, "/api/v2/organizations/"+gone.Name, nil)
		del.Header.Set("Authorization", "Bearer "+f.tokens["owner-user"])
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, del)
		if w.Code != http.StatusNoContent {
			t.Fatalf("delete organization: %d %s", w.Code, w.Body.String())
		}
		var deletes int64
		f.db.Raw(`SELECT count(*) FROM public.audit_logs WHERE organization_id = ? AND action = 'delete'`, gone.ID).Scan(&deletes)
		if deletes != 1 {
			t.Fatalf("the delete event is not in the chain (%d)", deletes)
		}
		r := f.post(t, f.router, platformPath+"?chain=org:"+strings.ToUpper(gone.ID.String()), f.tokens["admin-platform"], nil)
		if r.code != http.StatusOK || r.verdict != "intact" || r.id != "org:"+gone.ID.String() || r.through == float64(0) {
			t.Fatalf("deleted organization's chain: %+v", r)
		}
	})
}

func TestAuditVerifyRouteRefusesCatalogueDrift(t *testing.T) {
	f := newTwoRoleVerifyFixture(t)
	const path = "/api/v2/admin/audit-events/actions/verify"
	verify := func() verifyResult { return f.post(t, f.router, path, f.tokens["admin-platform"], nil) }
	if err := audittest.InsertEvent(f.af, f.name, "public", audittest.App, audittest.EventRow{Action: "update", ResourceType: "test"}); err != nil {
		t.Fatal(err)
	}
	if result := verify(); result.code != http.StatusOK || result.verdict != "intact" || result.through != float64(1) {
		t.Fatalf("before drift: %+v", result)
	}
	if err := f.af.Exec(f.name, audittest.Migration, `ALTER TABLE public.audit_logs DISABLE TRIGGER audit_logs_no_update`); err != nil {
		t.Fatal(err)
	}
	if result := verify(); result.code != http.StatusInternalServerError || result.verdict != "" {
		t.Fatalf("after disabling the trigger: %+v, want 500 without a verdict", result)
	}
}
