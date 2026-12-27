// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestOrganizationMembershipStatusFilter(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)
	repo := repository.NewOrganizationRepository(f.db)
	match := "matched-" + f.outsider.Email
	for _, email := range []string{match, "pending-" + f.outsider.Email, "matched-" + f.owner.Email} {
		if _, err := repo.CreateInvitation(t.Context(), f.orgA.ID, email, nil); err != nil {
			t.Fatal(err)
		}
	}
	list := func(t *testing.T, query url.Values, total int64) []handlers.OrgMembershipResource {
		t.Helper()
		path := "/api/v2/organizations/" + f.orgA.Name + "/organization-memberships?" + query.Encode()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+f.tokens["owner-user"])
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d, want 200: %s", rec.Code, rec.Body)
		}
		var doc struct {
			Data []handlers.OrgMembershipResource
			Meta jsonapi.PaginationMeta
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Meta.Pagination.TotalCount; got == nil || *got != total {
			t.Fatalf("expected total %d: %s", total, rec.Body)
		}
		return doc.Data
	}

	for _, tc := range []struct {
		status string
		total  int64
	}{{"invited", 3}, {"active", 2}} {
		t.Run(tc.status, func(t *testing.T) {
			seen := make(map[string]bool)
			for page := int64(1); page <= tc.total; page++ {
				rows := list(t, url.Values{"filter[status]": {tc.status}, "page[size]": {"1"}, "page[number]": {strconv.FormatInt(page, 10)}}, tc.total)
				if len(rows) != 1 || rows[0].Attributes.Status != tc.status || seen[rows[0].ID] {
					t.Fatalf("unexpected page %d: %+v", page, rows)
				}
				seen[rows[0].ID] = true
			}
		})
	}
	t.Run("unknown status", func(t *testing.T) {
		if rows := list(t, url.Values{"filter[status]": {"unknown"}}, 5); len(rows) != 5 {
			t.Fatalf("got %d rows, want 5", len(rows))
		}
	})
	t.Run("email and search", func(t *testing.T) {
		rows := list(t, url.Values{"filter[email]": {match, "pending-" + f.outsider.Email}, "q": {"matched"}, "filter[status]": {"invited"}}, 1)
		if len(rows) != 1 || rows[0].Attributes.Email != match {
			t.Fatalf("unexpected memberships: %+v", rows)
		}
	})
}
