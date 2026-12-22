// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// The GPG key routes hold an API token to its organization, its scope level and the organization's
// user token policy, as every /api/v2 route does.
func TestGPGKeys_TokenHeldToItsOrganizationAndScope(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	key := &models.GPGKey{OrganizationID: f.orgB.ID, KeyID: "ABCD" + f.sfx, ASCIIArmor: "armor-" + f.sfx, CreatedBy: f.owner.ID}
	if err := f.db.Create(key).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("organization_id = ?", f.orgB.ID).Delete(&models.GPGKey{})
		f.db.Model(&models.Organization{}).Where("id = ?", f.orgB.ID).Update("user_tokens_enabled", true)
	})

	h := NewGPGKeyHandler(repository.NewGPGKeyRepository(f.db), repository.NewOrganizationRepository(f.db), f.authSvc, newProviderRBAC(f.db), middleware.NewDBOrgResolver(f.db))
	const base = "/api/registry/private/v2/gpg-keys"
	do := func(token *models.APIKey, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", *token.UserID)
			c.Set("api_key", token)
			c.Set("token_kind", token.Kind)
			if token.OrganizationID != nil {
				c.Set("token_org_id", *token.OrganizationID)
			}
			c.Next()
		})
		r.POST("/api/registry/:registry/v2/gpg-keys", h.CreateGPGKey)
		r.GET("/api/registry/:registry/v2/gpg-keys", h.ListGPGKeys)
		r.GET("/api/registry/:registry/v2/gpg-keys/:namespace/:key_id", h.GetGPGKey)
		r.PATCH("/api/registry/:registry/v2/gpg-keys/:namespace/:key_id", h.UpdateGPGKey)
		r.DELETE("/api/registry/:registry/v2/gpg-keys/:namespace/:key_id", h.DeleteGPGKey)
		req := httptest.NewRequestWithContext(scopedContext(t, token), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	orgToken := func(org uuid.UUID, scopes ...string) *models.APIKey {
		return &models.APIKey{Kind: models.APIKeyKindOrg, UserID: &f.owner.ID, OrganizationID: &org, Scopes: scopes}
	}
	one := base + "/" + f.orgB.Name + "/" + key.KeyID
	list := base + "?filter%5Bnamespace%5D=" + f.orgB.Name
	create := `{"data":{"type":"gpg-keys","attributes":{"namespace":"` + f.orgB.Name + `","ascii-armor":"x"}}}`

	// f.owner owns both organizations; the token is bound to the other one.
	elsewhere := orgToken(f.orgA.ID)
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, base, create}, {http.MethodGet, one, ""}, {http.MethodPatch, one, "{}"}, {http.MethodDelete, one, ""},
	} {
		if rec := do(elsewhere, tc.method, tc.path, tc.body); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s with another organization's token = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	if rec := do(elsewhere, http.MethodGet, list, ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), key.KeyID) {
		t.Errorf("list with another organization's token = %d %s, want an empty list", rec.Code, rec.Body.String())
	}

	reader := orgToken(f.orgB.ID, "org:"+f.orgB.ID.String()+":read")
	if rec := do(reader, http.MethodGet, one, ""); rec.Code != http.StatusOK {
		t.Errorf("read with a read token = %d, want 200", rec.Code)
	}
	for _, tc := range []struct{ method, path, body string }{{http.MethodPost, base, create}, {http.MethodPatch, one, "{}"}, {http.MethodDelete, one, ""}} {
		if rec := do(reader, tc.method, tc.path, tc.body); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a read token = %d, want 403", tc.method, rec.Code)
		}
	}

	// A plain member's user token follows the organization's user token policy.
	f.team(t, f.orgB, "readers-"+f.sfx, f.member)
	personal := &models.APIKey{Kind: models.APIKeyKindUser, UserID: &f.member.ID}
	if rec := do(personal, http.MethodGet, one, ""); rec.Code != http.StatusOK {
		t.Errorf("read with a member's user token = %d, want 200", rec.Code)
	}
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgB.ID).Update("user_tokens_enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	if rec := do(personal, http.MethodGet, one, ""); rec.Code != http.StatusForbidden {
		t.Errorf("read with a user token where they are disabled = %d, want 403", rec.Code)
	}

	// A team token acts with its team's own permission.
	managers := f.team(t, f.orgB, "providers-"+f.sfx)
	teamToken := orgToken(f.orgB.ID, "team:"+managers.ID.String()+":admin")
	teamToken.IsTeamToken, teamToken.TeamID = true, &managers.ID
	if rec := do(teamToken, http.MethodDelete, one, ""); rec.Code != http.StatusForbidden {
		t.Errorf("delete with a team token without manage-providers = %d, want 403", rec.Code)
	}
	access := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: managers.ID, ManageProviders: true}
	if err := f.db.Create(access).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", access.ID).Delete(&models.TeamOrganizationAccess{}) })
	if rec := do(teamToken, http.MethodPost, base, create); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid GPG key") {
		t.Errorf("create with a team token with manage-providers = %d %s, want the key itself judged", rec.Code, rec.Body.String())
	}

	if rec := do(orgToken(f.orgB.ID), http.MethodDelete, one, ""); rec.Code != http.StatusNoContent {
		t.Errorf("delete with the organization's own token = %d %s, want 204", rec.Code, rec.Body.String())
	}
}
