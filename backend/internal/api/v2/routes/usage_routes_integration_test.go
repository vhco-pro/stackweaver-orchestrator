// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func newUsageRouteFixture(t *testing.T) *verifyFixture {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	if redisDB := os.Getenv("TEST_REDIS_DB"); redisDB != "" {
		t.Setenv("REDIS_DB", redisDB)
	}
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	t.Cleanup(func() {
		if err := tx.Rollback().Error; err != nil {
			t.Error(err)
		}
	})
	f := seedVerifyFixture(t, &verifyFixture{db: tx})
	t.Cleanup(func() {
		if err := tx.Where("organization_id IN ?", []uuid.UUID{f.orgA.ID, f.orgB.ID}).
			Delete(&models.UsageExecution{}).Error; err != nil {
			t.Error(err)
		}
	})
	return f
}

func usageGET(f *verifyFixture, path, token string, session *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if session != nil {
		req.AddCookie(session)
		browserHeaders(req)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func usageHTTPStatus(t *testing.T, w *httptest.ResponseRecorder, want int, detail string) {
	t.Helper()
	if w.Code != want || (detail != "" && !strings.Contains(w.Body.String(), detail)) {
		t.Fatalf("HTTP %d, want %d with %q: %s", w.Code, want, detail, w.Body)
	}
}

type usageCapacityAnswer struct {
	Runs    int64   `json:"runs"`
	Jobs    int64   `json:"jobs"`
	Syncs   int64   `json:"syncs"`
	Seconds float64 `json:"seconds"`
	Minutes int64   `json:"minutes"`
}

type usageSummaryAnswer struct {
	Month            string              `json:"month"`
	OrganizationName string              `json:"organization-name"`
	MemberCount      int64               `json:"member-count"`
	Hosted           usageCapacityAnswer `json:"hosted"`
	Own              usageCapacityAnswer `json:"own"`
}

func checkUsageSummary(t *testing.T, w *httptest.ResponseRecorder, orgID uuid.UUID, want usageSummaryAnswer) {
	t.Helper()
	usageHTTPStatus(t, w, http.StatusOK, "")
	var doc struct {
		Data struct {
			Type       string             `json:"type"`
			ID         string             `json:"id"`
			Attributes usageSummaryAnswer `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Data.Type != "usage-summaries" || doc.Data.ID != orgID.String() || doc.Data.Attributes != want {
		t.Fatalf("want usage for %s with %+v, got %s", orgID, want, w.Body)
	}
}

func TestOrganizationUsage_Readers(t *testing.T) {
	f := newUsageRouteFixture(t)
	project := models.Project{OrganizationID: f.orgA.ID, Name: "usage-route"}
	pool := models.AgentPool{OrganizationID: f.orgA.ID, Name: "usage-route"}
	for _, row := range []any{&project, &pool} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	_, projectToken, err := f.keys.CreateAPIKey(f.owner.ID, "usage project", []string{"project:" + project.ID.String() + ":read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	orgScope := "org:" + f.orgA.ID.String() + ":"
	_, readToken, err := f.keys.CreateAPIKey(f.owner.ID, "usage reader", []string{orgScope + "read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, registrationToken, err := f.keys.CreateAPIKey(f.owner.ID, "usage registration", []string{orgScope + "runner:register"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, launcherToken, err := f.keys.CreateRunnerToken(f.owner.ID, uuid.New(), f.orgA.ID, pool.ID, "usage launcher")
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey, recoveryToken, err := apikey.PrepareStateRecoveryToken(apikey.StateRecoveryPrincipal{
		WorkspaceID: "ws-usage-test", OperationID: uuid.New(), OperatorID: f.owner.ID, OrganizationID: f.orgA.ID,
	}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(recoveryKey).Error; err != nil {
		t.Fatal(err)
	}

	path := "/api/v2/organizations/" + f.orgA.Name + "/usage"
	const month = "2026-01"
	for _, tc := range []struct {
		name    string
		token   string
		session *http.Cookie
	}{
		{name: "member session", session: f.sessions["member"]},
		{name: "member user token", token: f.tokens["member-user"]},
		{name: "organization token", token: f.tokens["organization"]},
		{name: "organization read key", token: readToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkUsageSummary(t, usageGET(f, path+"?month="+month, tc.token, tc.session), f.orgA.ID, usageSummaryAnswer{
				Month: month, OrganizationName: f.orgA.Name, MemberCount: 2,
			})
		})
	}
	t.Run("default UTC month", func(t *testing.T) {
		month := time.Now().UTC().Format("2006-01")
		checkUsageSummary(t, usageGET(f, path, "", f.sessions["member"]), f.orgA.ID, usageSummaryAnswer{
			Month: month, OrganizationName: f.orgA.Name, MemberCount: 2,
		})
	})
	for _, tc := range []struct {
		name, path, token string
		session           *http.Cookie
		status            int
		detail            string
	}{
		{name: "another organization's token", path: "/api/v2/organizations/" + f.orgB.Name + "/usage", token: f.tokens["organization"], status: http.StatusNotFound, detail: "resource not found"},
		{name: "team token", path: path, token: f.tokens["team"], status: http.StatusForbidden},
		{name: "project key", path: path, token: projectToken, status: http.StatusForbidden},
		{name: "registration-only key", path: path, token: registrationToken, status: http.StatusForbidden},
		{name: "state recovery token", path: path, token: recoveryToken, status: http.StatusUnauthorized},
		{name: "launcher token", path: path, token: launcherToken, status: http.StatusForbidden},
		{name: "job token", path: path, token: f.tokens["job"], status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usageHTTPStatus(t, usageGET(f, tc.path, tc.token, tc.session), tc.status, tc.detail)
		})
	}
	t.Run("an organization the reader does not belong to answers as one that does not exist", func(t *testing.T) {
		for _, query := range []string{"", "?month=" + month, "?month=december"} {
			theirs := usageGET(f, path+query, "", f.sessions["outsider"])
			missing := usageGET(f, "/api/v2/organizations/missing-"+f.orgA.Name+"/usage"+query, "", f.sessions["outsider"])
			usageHTTPStatus(t, theirs, http.StatusNotFound, "")
			if theirs.Code != missing.Code || theirs.Body.String() != missing.Body.String() {
				t.Errorf("answers with %q differ: %d %s and %d %s", query, theirs.Code, theirs.Body, missing.Code, missing.Body)
			}
		}
	})
	for _, bad := range []string{"2026-13", "december", "2026-1", ""} {
		t.Run("invalid month "+bad, func(t *testing.T) {
			usageHTTPStatus(t, usageGET(f, path+"?month="+bad, "", f.sessions["member"]), http.StatusUnprocessableEntity, "YYYY-MM")
		})
	}
}

func TestAdminUsage_Readers(t *testing.T) {
	f := newUsageRouteFixture(t)
	_, plain, err := f.keys.CreateUserToken(f.admin.ID, "admin without scope", nil)
	if err != nil {
		t.Fatal(err)
	}
	summaryPath := "/api/v2/admin/organizations/" + f.orgA.ID.String() + "/usage?month=2026-02"
	const searchPath = "/api/v2/admin/usage-organizations"
	former := f.orgA.Name + "-former"
	for _, row := range []struct {
		name, start string
	}{
		{name: former, start: "2026-01-03T00:00:00Z"},
		{name: f.orgA.Name, start: "2026-02-03T00:00:00Z"},
	} {
		if err := f.db.Exec(`
			INSERT INTO usage_executions
			    (organization_id, organization_name, kind, work_id, attempt, capacity, started_at, ended_at, closed_by)
			VALUES (?, ?, 'plan', ?, 1, 'hosted', CAST(? AS timestamptz), CAST(? AS timestamptz) + interval '65 seconds', 'claim')
		`, f.orgA.ID, row.name, uuid.NewString(), row.start, row.start).Error; err != nil {
			t.Fatal(err)
		}
	}
	want := usageSummaryAnswer{
		Month: "2026-02", OrganizationName: f.orgA.Name, MemberCount: 2,
		Hosted: usageCapacityAnswer{Runs: 1, Seconds: 65, Minutes: 2},
	}
	t.Run("admin session", func(t *testing.T) {
		checkUsageSummary(t, usageGET(f, summaryPath, "", f.sessions["admin"]), f.orgA.ID, want)
	})
	t.Run("admin scoped token", func(t *testing.T) {
		checkUsageSummary(t, usageGET(f, summaryPath, f.tokens["admin-platform"], nil), f.orgA.ID, want)
	})
	t.Run("blank recorded name search", func(t *testing.T) {
		for _, query := range []string{"", "?q=", "?q=%20%20"} {
			usageHTTPStatus(t, usageGET(f, searchPath+query, f.tokens["admin-platform"], nil), http.StatusOK, `"data":[]`)
		}
	})
	for _, tc := range []struct {
		name    string
		token   string
		session *http.Cookie
	}{
		{name: "plain admin token", token: plain},
		{name: "owner session", session: f.sessions["owner"]},
		{name: "organization token", token: f.tokens["organization"]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range []string{summaryPath, searchPath} {
				usageHTTPStatus(t, usageGET(f, path, tc.token, tc.session), http.StatusNotFound, `"errors"`)
			}
		})
	}

	t.Run("retained organization keeps its current name", func(t *testing.T) {
		const suffix = "-renamed"
		org := *f.orgA
		org.Name += suffix
		repo := repository.NewOrganizationRepository(f.db)
		if err := repo.Update(f.orgA, &org, false); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Where("name = ?", org.Name).Delete(&models.ReservedOrganizationName{}).Error; err != nil {
				t.Error(err)
			}
		})
		if removed, err := repo.Tombstone(org.ID, f.admin.ID); err != nil || !removed {
			t.Fatalf("retaining the organization: %v, %v", removed, err)
		}
		retained := want
		retained.OrganizationName = org.Name
		response := usageGET(f, summaryPath, f.tokens["admin-platform"], nil)
		if err := repo.Restore(org.ID, f.admin.ID); err != nil {
			t.Fatal(err)
		}
		original := *f.orgA
		if err := repo.Update(&org, &original, false); err != nil {
			t.Fatal(err)
		}
		checkUsageSummary(t, response, org.ID, retained)
	})

	t.Run("purged organization and recorded names", func(t *testing.T) {
		repo := repository.NewOrganizationRepository(f.db)
		if removed, err := repo.Tombstone(f.orgA.ID, f.admin.ID); err != nil || !removed {
			t.Fatalf("retaining the organization before purge: %v, %v", removed, err)
		}
		removed, err := repo.Purge(f.orgA.ID, true)
		if err != nil || !removed {
			t.Fatalf("removing the organization: removed=%t, err=%v", removed, err)
		}
		purged := want
		purged.MemberCount = 0
		checkUsageSummary(t, usageGET(f, summaryPath, f.tokens["admin-platform"], nil), f.orgA.ID, purged)
		for _, name := range []string{f.orgA.Name, former} {
			w := usageGET(f, searchPath+"?q="+url.QueryEscape(strings.ToUpper(name)), f.tokens["admin-platform"], nil)
			usageHTTPStatus(t, w, http.StatusOK, "")
			var doc struct {
				Data []struct {
					Type       string `json:"type"`
					ID         string `json:"id"`
					Attributes struct {
						OrganizationID uuid.UUID `json:"organization-id"`
						Name           string    `json:"name"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			found := false
			ids := map[string]bool{}
			for _, entry := range doc.Data {
				if entry.Type != "usage-organizations" || entry.ID == "" || ids[entry.ID] {
					t.Fatalf("invalid search resource: %+v", entry)
				}
				ids[entry.ID] = true
				found = found || (entry.Attributes.OrganizationID == f.orgA.ID && entry.Attributes.Name == name)
			}
			if !found {
				t.Fatalf("search for %q did not find %s: %s", name, f.orgA.ID, w.Body)
			}
		}
	})
	t.Run("unknown organization ID", func(t *testing.T) {
		path := "/api/v2/admin/organizations/" + uuid.NewString() + "/usage"
		usageHTTPStatus(t, usageGET(f, path, f.tokens["admin-platform"], nil), http.StatusNotFound, `"errors"`)
	})
	t.Run("revoked administrator flag", func(t *testing.T) {
		if changed, err := repository.NewUserRepository(f.db).SetPlatformAdmin(f.admin.ID, false, false); err != nil || !changed {
			t.Fatalf("revoking the administrator flag: changed=%t, err=%v", changed, err)
		}
		for _, path := range []string{summaryPath, searchPath} {
			usageHTTPStatus(t, usageGET(f, path, f.tokens["admin-platform"], nil), http.StatusNotFound, `"errors"`)
			usageHTTPStatus(t, usageGET(f, path, "", f.sessions["admin"]), http.StatusNotFound, `"errors"`)
		}
	})
}
