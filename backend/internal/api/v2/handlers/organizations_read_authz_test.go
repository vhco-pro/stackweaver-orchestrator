// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/repository"
)

// An organization's document and entitlements are read by its members. To anyone else it does not
// exist: the answer is the one an unknown name gets.
func TestOrganizationRead_RequiresMembership(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	h := NewOrganizationHandlerV2(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db), nil, f.authSvc, nil, newProviderRBAC(f.db), f.db)
	r := platformAdminRouter()
	r.GET("/api/v2/organizations/:name", h.Get)
	r.GET("/api/v2/organizations/:name/entitlement-set", h.GetEntitlementSet)
	for _, suffix := range []string{"", "/entitlement-set"} {
		path := "/api/v2/organizations/" + f.orgA.Name + suffix
		if rec := platformAdminCall(t, r, http.MethodGet, path, browserAs(f.member), ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), f.orgA.ID.String()) {
			t.Errorf("GET %s as a member = %d %s", path, rec.Code, rec.Body.String())
		}
		if rec := platformAdminCall(t, r, http.MethodGet, path, identity{}, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s unauthenticated = %d, want 401", path, rec.Code)
		}
		outside := platformAdminCall(t, r, http.MethodGet, path, browserAs(f.plain), "")
		unknown := platformAdminCall(t, r, http.MethodGet, "/api/v2/organizations/no-such-"+f.sfx+suffix, browserAs(f.plain), "")
		if outside.Code != http.StatusNotFound || outside.Body.String() != unknown.Body.String() {
			t.Errorf("GET %s from outside = %d %s, want the answer of an unknown name: %s", path, outside.Code, outside.Body.String(), unknown.Body.String())
		}
	}
}
