// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A key that carries only the launcher registration scope, through the router the server mounts,
// reads nothing on the routes that answer for the caller's memberships. A read key of the same
// organization still does.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

func TestScopedTokens_RegistrationKeyReadsNoMembershipRoute(t *testing.T) {
	f := setupScopedTokens(t)
	registration := f.scopedKey(t, "org:"+f.org.ID.String()+":runner:register")
	read := f.scopedKey(t, "org:"+f.org.ID.String()+":read")
	for _, path := range []string{
		"/api/v2/dashboard/stats",
		"/api/v2/dashboard/operations",
		"/api/v2/organizations",
		"/api/v2/account/details",
		"/api/v2/activities/recent",
	} {
		t.Run(path, func(t *testing.T) {
			if rec := f.do(t, registration, http.MethodGet, path, nil); rec.Code != http.StatusForbidden {
				t.Errorf("a registration key: GET %s = %d, want 403.\nbody: %s", path, rec.Code, rec.Body.String())
			}
			if rec := f.do(t, read, http.MethodGet, path, nil); rec.Code != http.StatusOK {
				t.Errorf("a read key: GET %s = %d, want 200.\nbody: %s", path, rec.Code, rec.Body.String())
			}
		})
	}
}
