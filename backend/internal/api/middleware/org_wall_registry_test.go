// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The routes the central Azure workload identity feature adds are classified in the org wall, so
// an API-key caller scoped to the organization reaches them and one scoped to another does not
// (#1113, D1, D3).
func TestOrgWallClassifiesTheIdentityRoutes(t *testing.T) {
	for route, want := range map[string]string{
		"/api/v2/ansible/inventories/:id/effective-settings": "resource:id",
		"/api/v2/organizations/:name/identity-bindings":      "org-by-name",
	} {
		if got := WallClass(route); got != want {
			t.Errorf("WallClass(%s) = %q, want %q", route, got, want)
		}
	}
}

// The organization's binding list answers an API key scoped to that organization and refuses one
// scoped to another (#1113, D3, AC-08).
func TestOrgWall_OrganizationIdentityBindingsByScope(t *testing.T) {
	org, other := uuid.New(), uuid.New()
	for _, c := range []struct {
		name  string
		token uuid.UUID
		want  int
	}{
		{"same organization", org, http.StatusOK},
		{"another organization", other, http.StatusNotFound},
	} {
		code := runWall(t, wallTestCase{
			route:      "/api/v2/organizations/:name/identity-bindings",
			reqPath:    "/api/v2/organizations/acme/identity-bindings",
			tokenKind:  models.APIKeyKindOrg,
			tokenOrgID: &c.token,
			apiKey:     orgKey(c.token, "read"),
			resolver:   &fakeResolver{org: org},
		})
		if code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, code, c.want)
		}
	}
}

// The Schedules redesign's read routes (upcoming runs, their organization list form and the
// preview of unsaved timing) are classified, so an API key scoped to the organization reaches them
// and one scoped to another is refused (the Schedules spec, AC-05).
func TestOrgWall_ScheduleUpcomingRoutesByScope(t *testing.T) {
	routes := []struct{ route, reqPath, class string }{
		{"/api/v2/ansible/schedules/:schedule_id/upcoming-runs", "/api/v2/ansible/schedules/" + uuid.NewString() + "/upcoming-runs", "resource:schedule_id"},
		{"/api/v2/organizations/:name/ansible/schedules/upcoming-runs", "/api/v2/organizations/acme/ansible/schedules/upcoming-runs", "org-by-name"},
		{"/api/v2/organizations/:name/ansible/schedules/preview", "/api/v2/organizations/acme/ansible/schedules/preview", "org-by-name"},
	}
	org, other := uuid.New(), uuid.New()
	for _, r := range routes {
		if got := WallClass(r.route); got != r.class {
			t.Errorf("WallClass(%s) = %q, want %q", r.route, got, r.class)
		}
		for _, c := range []struct {
			name  string
			token uuid.UUID
			want  int
		}{
			{"same organization", org, http.StatusOK},
			{"another organization", other, http.StatusNotFound},
		} {
			code := runWall(t, wallTestCase{
				route:      r.route,
				reqPath:    r.reqPath,
				tokenKind:  models.APIKeyKindOrg,
				tokenOrgID: &c.token,
				apiKey:     orgKey(c.token, "read"),
				resolver:   &fakeResolver{org: org},
			})
			if code != c.want {
				t.Errorf("%s, %s: got %d, want %d", r.route, c.name, code, c.want)
			}
		}
	}
}

// The health routes of a VCS connection are resolved through the connection, so an API key scoped
// to its organization reaches them and one scoped to another is answered as if there were none, as on
// every other connection route.
func TestOrgWall_VCSConnectionHealthRoutesByScope(t *testing.T) {
	org, other := uuid.New(), uuid.New()
	for _, name := range []string{"health", "poll-states"} {
		route := "/api/v2/vcs-connections/:id/" + name
		if got := WallClass(route); got != "resource:id" {
			t.Errorf("WallClass(%s) = %q, want resource:id", route, got)
		}
		for token, want := range map[uuid.UUID]int{org: http.StatusOK, other: http.StatusNotFound} {
			code := runWall(t, wallTestCase{
				route:      route,
				reqPath:    "/api/v2/vcs-connections/" + uuid.NewString() + "/" + name,
				tokenKind:  models.APIKeyKindOrg,
				tokenOrgID: &token,
				apiKey:     orgKey(token, "read"),
				resolver:   &fakeResolver{org: org},
			})
			if code != want {
				t.Errorf("%s with a token of the connection's organization (%v): got %d, want %d", route, token == org, code, want)
			}
		}
	}
}
