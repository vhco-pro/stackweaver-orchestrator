// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// A module list or search pages over the modules its caller can see: the page, and whether there
// is a next one, come from that same set.
func TestRegistryModules_PagesCountVisibleModulesOnly(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	prefix := "vis" + f.sfx
	for _, name := range []string{prefix + "-a", prefix + "-b"} {
		m := &models.Module{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: name, Provider: "aws"}
		if err := f.db.Create(m).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", m.ID).Delete(&models.Module{}) })
	}
	orgRepo := repository.NewOrganizationRepository(f.db)
	h := NewRegistryModuleHandler(registry.NewModuleService(repository.NewModuleRepository(f.db), repository.NewModuleVersionRepository(f.db),
		repository.NewModuleDownloadRepository(f.db), orgRepo, storagetest.NewMemory()), f.authSvc, orgRepo, middleware.NewDBOrgResolver(f.db))
	r := platformAdminRouter()
	r.GET("/v1/modules/search", h.SearchModules)
	r.GET("/v1/modules/:namespace", h.ListModules)

	for _, path := range []string{
		"/v1/modules/search?q=" + prefix + "&namespace=" + f.orgA.Name + "&limit=1",
		"/v1/modules/" + f.orgA.Name + "?limit=1",
	} {
		for _, offset := range []string{"&offset=0", "&offset=-1"} {
			for _, as := range []identity{{}, browserAs(f.plain)} {
				if n, next := modulePage(t, r, path+offset, as); n != 0 || next != 0 {
					t.Errorf("%s%s from outside: %d modules, next offset %d, want neither", path, offset, n, next)
				}
			}
			if n, next := modulePage(t, r, path+offset, browserAs(f.member)); n != 1 || next != 1 {
				t.Errorf("%s%s as a member: %d modules, next offset %d, want 1 and 1", path, offset, n, next)
			}
		}
		if n, next := modulePage(t, r, path+"&offset=1", browserAs(f.member)); n != 1 || next != 0 {
			t.Errorf("%s last page: %d modules, next offset %d, want 1 and none", path, n, next)
		}
	}
	// The search text is matched literally.
	if n, _ := modulePage(t, r, "/v1/modules/search?q=vis%25-a&limit=5", browserAs(f.member)); n != 0 {
		t.Errorf("a percent sign matched %d modules, want it matched literally", n)
	}
}

func TestBuildSearchNextURL_EncodesTheSearch(t *testing.T) {
	verified := true
	link, err := url.Parse(buildSearchNextURL("a&limit=9 b", 15, 5, "acme", "aws", &verified))
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{"q": {"a&limit=9 b"}, "offset": {"15"}, "limit": {"5"}, "namespace": {"acme"}, "provider": {"aws"}, "verified": {"true"}}
	if got := link.Query(); link.Path != "/v1/modules/search" || got.Encode() != want.Encode() {
		t.Errorf("next page link = %s, want the query %s", link, want.Encode())
	}
}

func modulePage(t *testing.T, r *gin.Engine, path string, as identity) (modules, nextOffset int) {
	t.Helper()
	rec := platformAdminCall(t, r, http.MethodGet, path, as, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
	}
	var page struct {
		Meta struct {
			NextOffset int `json:"next_offset"`
		} `json:"meta"`
		Modules []json.RawMessage `json:"modules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return len(page.Modules), page.Meta.NextOffset
}
