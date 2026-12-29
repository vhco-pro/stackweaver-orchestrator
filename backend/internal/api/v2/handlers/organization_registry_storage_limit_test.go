// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestOrganizationRegistryStorageLimit_AboveTheDeploymentIsForAPlatformAdmin(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	t.Setenv("STACKWEAVER_REGISTRY_STORAGE_LIMIT", "10Gi")
	const ceiling int64 = 10 << 30

	orgs := repository.NewOrganizationRepository(f.db)
	orgHandler := NewOrganizationHandlerV2(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db),
		repository.NewAgentPoolRepository(f.db), f.authSvc, nil, newProviderRBAC(f.db), f.db)
	orgHandler.SetPlatformAdmin(f.admins)
	auditRecorder := &countingRecorder{}
	orgHandler.recorder = auditRecorder
	adminHandler := NewAdminOrganizationsHandlerV2(f.db, f.admins)
	router := platformAdminRouter()
	router.PATCH("/api/v2/organizations/:name", orgHandler.Update)
	router.GET("/api/v2/organizations/:name", orgHandler.Get)
	router.GET("/api/v2/admin/organizations/:name", adminHandler.Show)
	router.PATCH("/api/v2/admin/organizations/:name", adminHandler.Update)

	path := "/api/v2/organizations/" + f.orgA.Name
	adminPath := "/api/v2/admin/organizations/" + f.orgA.Name
	owner, admin := browserAs(f.owner), browserAs(f.admin)
	patch := func(path string, as identity, attrs string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := platformAdminCall(t, router, http.MethodPatch, path, as,
			`{"data":{"type":"organizations","attributes":`+attrs+`}}`)
		if rec.Code != want {
			t.Errorf("PATCH %s returned %d %s, want %d", path, rec.Code, rec.Body, want)
		}
		return rec
	}
	limit := func(bytes int64) string {
		return fmt.Sprintf(`{"registry-storage-limit":%d}`, bytes)
	}
	checkLimit := func(rec *httptest.ResponseRecorder, want int64) {
		t.Helper()
		var result struct {
			Data struct {
				Attributes struct {
					Limit *int64 `json:"registry-storage-limit"`
				}
			}
		}
		err := json.Unmarshal(rec.Body.Bytes(), &result)
		if rec.Code != http.StatusOK || err != nil || result.Data.Attributes.Limit == nil || *result.Data.Attributes.Limit != want {
			t.Errorf("response %d %s does not hold a storage limit of %d", rec.Code, rec.Body, want)
		}
	}

	checkLimit(patch(path, owner, limit(ceiling), 200), ceiling)
	if len(auditRecorder.events) != 1 || auditRecorder.events[0].Details["registry-storage-limit"] != ceiling {
		t.Errorf("setting the storage limit recorded %+v, want the new limit %d", auditRecorder.events, ceiling)
	}
	checkLimit(patch(path, owner, limit(ceiling/2), 200), ceiling/2)
	patch(path, owner, limit(ceiling+1), 403)
	patch(path, owner, limit(-1), 422)
	patch(path, browserAs(f.member), limit(1), 403)
	checkLimit(patch(path, owner, limit(0), 200), 0)
	if len(auditRecorder.events) != 3 || auditRecorder.events[2].Details["registry-storage-limit"] != int64(0) {
		t.Errorf("resetting the storage limit recorded %+v, want an explicit zero", auditRecorder.events)
	}

	patch(path, admin, limit(2*ceiling), 403)
	checkLimit(patch(adminPath, admin, limit(2*ceiling), 200), 2*ceiling)
	patch(adminPath, admin, limit(-1), 422)
	patch(adminPath, admin, `{"registry-storage-limit":1,"name":"forbidden"}`, 422)
	for _, caller := range []identity{
		owner, browserAs(f.member), browserAs(f.plain),
		{},
		{user: f.admin.ID, method: "api_key", tokenKind: models.APIKeyKindOrg, scopes: []string{"platform:admin"}},
		{user: f.admin.ID, method: "api_key", tokenKind: models.APIKeyKindUser},
	} {
		patch(adminPath, caller, limit(1), 404)
	}
	checkLimit(platformAdminCall(t, router, http.MethodGet, adminPath, admin, ""), 2*ceiling)
	checkLimit(platformAdminCall(t, router, http.MethodGet, path, owner, ""), 2*ceiling)

	loaded, err := orgs.GetByName(f.orgA.Name)
	if err != nil {
		t.Fatal(err)
	}
	checkLimit(patch(adminPath, admin, limit(ceiling/4), 200), ceiling/4)
	edited := *loaded
	edited.Description = "An edit from before the administrator lowered the limit."
	if err := orgs.Update(loaded, &edited, false); err != nil {
		t.Fatal(err)
	}
	if edited.RegistryStorageLimit != ceiling/4 {
		t.Errorf("a description edit from a stale copy returned limit %d, want %d", edited.RegistryStorageLimit, ceiling/4)
	}

	// Change the limit between the owner's initial read and the repository's locking read.
	setRegistryTestLimit(t, f.db, f.orgA.ID, 2*ceiling)
	const callback = "test-registry-limit:change-before-lock"
	read := f.db.Callback().Query()
	var lowered bool
	if err := read.Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if _, locking := tx.Statement.Clauses["FOR"]; !lowered && locking && tx.Statement.Table == "organizations" {
			lowered = true
			setRegistryTestLimit(t, f.db, f.orgA.ID, ceiling/4)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Remove(callback); err != nil {
			t.Error(err)
		}
	})
	patch(path, owner, limit(ceiling+1), 403)
	if !lowered {
		t.Error("the test did not interleave the limit change with the owner's edit")
	}
	checkLimit(platformAdminCall(t, router, http.MethodGet, path, owner, ""), ceiling/4)
}

func TestOrganizationRegistryStorageLimit_RejectsOnCreate(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	orgs := repository.NewOrganizationRepository(f.db)
	handler := NewOrganizationHandlerV2(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db),
		repository.NewAgentPoolRepository(f.db), f.authSvc, nil, newProviderRBAC(f.db), f.db)
	handler.recorder = &countingRecorder{}
	router := platformAdminRouter()
	router.POST("/api/v2/organizations", handler.Create)

	for i, value := range []string{"-1", "0", "100", "null"} {
		name := fmt.Sprintf("registry-limit-create-%s-%d", f.sfx, i)
		t.Cleanup(func() {
			org, err := orgs.GetByName(name)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			if err := orgs.UndoCreate(org.ID); err != nil {
				t.Error(err)
			}
		})
		body := fmt.Sprintf(`{"data":{"type":"organizations","attributes":{"name":%q,"email":"owner@test.local","registry-storage-limit":%s}}}`, name, value)
		rec := platformAdminCall(t, router, http.MethodPost, "/api/v2/organizations", browserAs(f.owner), body)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("creating with a registry storage limit of %s returned %d %s, want 422", value, rec.Code, rec.Body)
		}
		if _, err := orgs.GetByName(name); !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Errorf("reading the refused organization: %v, want record not found", err)
		}
	}
}
