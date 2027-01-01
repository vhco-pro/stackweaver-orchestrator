// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestStorageQuotaOrgWall(t *testing.T) {
	f := newUsageRouteFixture(t)
	project := models.Project{OrganizationID: f.orgA.ID, Name: "storage-auth"}
	require.NoError(t, f.db.Create(&project).Error)
	_, projectKey, err := f.keys.CreateAPIKey(f.owner.ID, "storage project",
		[]string{"project:" + project.ID.String() + ":read"}, nil)
	require.NoError(t, err)

	for _, tc := range []struct {
		name, method, prefix, suffix string
		session                      *http.Cookie
		token                        string
		own, foreign                 int
	}{
		{"read session", http.MethodGet, "/api/v2/organizations/", "/storage", f.sessions["owner"], "", 200, 403},
		{"read organization key", http.MethodGet, "/api/v2/organizations/", "/storage", nil, f.tokens["organization"], 200, 404},
		{"read project key", http.MethodGet, "/api/v2/organizations/", "/storage", nil, projectKey, 403, 404},
		{"measure session", http.MethodPost, "/api/v2/organizations/", "/storage/actions/measure", f.sessions["owner"], "", 200, 403},
		{"measure organization key", http.MethodPost, "/api/v2/organizations/", "/storage/actions/measure", nil, f.tokens["organization"], 403, 404},
		{"measure project key", http.MethodPost, "/api/v2/organizations/", "/storage/actions/measure", nil, projectKey, 403, 404},
		{"admin owner's session", http.MethodGet, "/api/v2/admin/organizations/", "/storage", f.sessions["owner"], "", 404, 404},
		{"admin platform session", http.MethodGet, "/api/v2/admin/organizations/", "/storage", f.sessions["admin"], "", 200, 200},
		{"admin organization key", http.MethodGet, "/api/v2/admin/organizations/", "/storage", nil, f.tokens["organization"], 404, 404},
		{"admin project key", http.MethodGet, "/api/v2/admin/organizations/", "/storage", nil, projectKey, 404, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cookie string
			if tc.session != nil {
				cookie = tc.session.Value
			}
			for _, target := range []struct {
				org  *models.Organization
				want int
			}{{f.orgA, tc.own}, {f.orgB, tc.foreign}} {
				resp := performAdminOrganizationRequest(t.Context(), f.router, tc.method,
					tc.prefix+target.org.Name+tc.suffix, tc.token, cookie, "")
				require.Equal(t, target.want, resp.Code, "%s: %s", target.org.Name, resp.Body)
				if target.want == http.StatusOK {
					require.Contains(t, resp.Body.String(), target.org.ID.String())
					require.Contains(t, resp.Body.String(), "storage-usage")
				}
			}
		})
	}
}
