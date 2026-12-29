// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestOrganizationCacheLimit_OwnerEditKeepsAnAdministratorsChange(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	t.Setenv("CACHE_SIZE_LIMIT", "2Gi")
	const gib int64 = 1 << 30

	orgs := repository.NewOrganizationRepository(f.db)
	handler := NewOrganizationHandlerV2(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db),
		repository.NewAgentPoolRepository(f.db), f.authSvc, nil, newProviderRBAC(f.db), f.db)
	handler.SetPlatformAdmin(f.admins)
	router := platformAdminRouter()
	router.PATCH("/api/v2/organizations/:name", handler.Update)
	router.PATCH("/api/v2/admin/organizations/:name", NewAdminOrganizationsHandlerV2(f.db, f.admins).Update)

	for _, tt := range []struct {
		name       string
		attributes string
		wantStatus int
		wantDetail string
	}{
		{"omitted limit", `{"description":"Owner edit"}`, http.StatusOK, ""},
		{"limit above the new bound", `{"cache-size-limit":3221225472}`, http.StatusForbidden, "set by a platform administrator only"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setLimit := func(bytes int64) error {
				return f.db.Model(&models.Organization{}).Where("id = ?", f.orgA.ID).
					UpdateColumn("cache_size_limit", bytes).Error
			}
			if err := setLimit(4 * gib); err != nil {
				t.Fatal(err)
			}

			// Let the administrator lower the limit after the owner's read, just before its lock.
			const callback = "test-cache-limit:change-before-lock"
			read := f.db.Callback().Query()
			var lowered bool
			if err := read.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
				if _, locking := tx.Statement.Clauses["FOR"]; !lowered && locking && tx.Statement.Table == "organizations" {
					lowered = true
					rec := platformAdminCall(t, router, http.MethodPatch, "/api/v2/admin/organizations/"+f.orgA.Name,
						browserAs(f.admin), `{"data":{"type":"organizations","attributes":{"cache-size-limit":1073741824}}}`)
					if rec.Code != http.StatusOK {
						tx.AddError(fmt.Errorf("lowering the cache size limit as administrator: status %d, body %s", rec.Code, rec.Body))
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := read.Remove(callback); err != nil {
					t.Error(err)
				}
			})

			rec := platformAdminCall(t, router, http.MethodPatch, "/api/v2/organizations/"+f.orgA.Name,
				browserAs(f.owner), `{"data":{"type":"organizations","attributes":`+tt.attributes+`}}`)
			if rec.Code != tt.wantStatus || !strings.Contains(rec.Body.String(), tt.wantDetail) {
				t.Errorf("owner PATCH = %d %s, want status %d and detail containing %q", rec.Code, rec.Body, tt.wantStatus, tt.wantDetail)
			}
			if !lowered {
				t.Fatal("the test did not lower the limit between the owner's read and lock")
			}
			var stored models.Organization
			if err := f.db.Take(&stored, "id = ?", f.orgA.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.CacheSizeLimit != gib {
				t.Errorf("stored cache size limit = %d, want %d", stored.CacheSizeLimit, gib)
			}
			if tt.wantStatus == http.StatusOK && stored.Description != "Owner edit" {
				t.Errorf("stored description = %q, want Owner edit", stored.Description)
			}
		})
	}
}
