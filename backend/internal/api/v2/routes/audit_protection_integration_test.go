// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// TestAuditProtectionRoute proves AC-08's callers in both modes: only a platform
// administrator reads the mode, and nobody else learns that the route exists.
func TestAuditProtectionRoute(t *testing.T) {
	t.Run("trigger-only", func(t *testing.T) { testAuditProtectionCallers(t, newVerifyFixture(t), "trigger-only") })
	t.Run("two-role", func(t *testing.T) { testAuditProtectionCallers(t, newTwoRoleVerifyFixture(t), "two-role") })
}

func testAuditProtectionCallers(t *testing.T, f *verifyFixture, mode string) {
	t.Helper()
	users := repository.NewUserRepository(f.db)
	mint := func(label string, user *models.User, scopes []string) {
		t.Helper()
		_, tok, err := f.keys.CreateUserTokenWithScopes(user.ID, label, nil, scopes)
		if err != nil {
			t.Fatalf("mint %s: %v", label, err)
		}
		f.tokens[label] = tok
	}
	mint("admin-unscoped", f.admin, nil)
	// A platform administrator when the token was made, and not any more.
	if _, err := users.SetPlatformAdmin(f.outsider.ID, true, false); err != nil {
		t.Fatal(err)
	}
	mint("former-admin", f.outsider, []string{"platform:admin"})
	if _, err := users.SetPlatformAdmin(f.outsider.ID, false, false); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		label   string
		token   string
		session *http.Cookie
		want    int
		body    string
	}{
		{"an administrator's session", "", f.sessions["admin"], http.StatusOK, `"mode":"` + mode + `"`},
		{"an administrator's platform:admin token", f.tokens["admin-platform"], nil, http.StatusOK, `"mode":"` + mode + `"`},
		{"no credential", "", nil, http.StatusUnauthorized, ""},
		{"an unknown bearer token", "tfe-unknown", nil, http.StatusUnauthorized, ""},
		{"a revoked job token", f.tokens["revoked-job"], nil, http.StatusForbidden, "job-token-revoked"},
		{"an organization owner's session", "", f.sessions["owner"], http.StatusNotFound, ""},
		{"an organization owner's token", f.tokens["owner-user"], nil, http.StatusNotFound, ""},
		{"an organization token", f.tokens["organization"], nil, http.StatusNotFound, ""},
		{"an administrator's token without the scope", f.tokens["admin-unscoped"], nil, http.StatusNotFound, ""},
		{"a scoped token of a former administrator", f.tokens["former-admin"], nil, http.StatusNotFound, ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/admin/audit-protection", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.session != nil {
				req.AddCookie(tc.session)
				browserHeaders(req)
			}
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			body := w.Body.String()
			if w.Code != tc.want || !strings.Contains(body, tc.body) {
				t.Fatalf("answered %d %s, want %d with %q", w.Code, body, tc.want, tc.body)
			}
			if tc.want == http.StatusOK && (!strings.Contains(body, `"type":"audit-protections"`) || !strings.Contains(body, `"id":"current"`)) {
				t.Fatalf("answered %s, want the audit-protections resource current", body)
			}
			if tc.want == http.StatusNotFound && (strings.Contains(body, "trigger-only") || strings.Contains(body, "two-role")) {
				t.Fatalf("a refusal tells the mode: %s", body)
			}
		})
	}
}
