// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// AuthorizeTokenOrgAdmin asks admin scope of an api-key caller whatever the method, and never
// lets the key owner's permissions stand in for a scope the key does not carry.
func TestAuthorizeTokenOrgAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	org := uuid.New()
	elsewhere := uuid.New()
	orgKey := func(bound uuid.UUID, scopes ...string) func(*gin.Context) {
		return func(c *gin.Context) {
			c.Set("token_kind", models.APIKeyKindOrg)
			c.Set("token_org_id", bound)
			c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &bound, Scopes: scopes})
		}
	}

	cases := []struct {
		name     string
		identity func(*gin.Context)
		want     bool
	}{
		{"a session", func(*gin.Context) {}, true},
		{"a user-bound token, which acts as its owner", func(c *gin.Context) {
			c.Set("token_kind", models.APIKeyKindUser)
			c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindUser})
		}, true},
		{"a write-scoped key", orgKey(org, "org:"+org.String()+":write"), false},
		{"an admin-scoped key", orgKey(org, "org:"+org.String()+":admin"), true},
		{"an unrestricted key", orgKey(org), true},
		{"a read-only key", orgKey(org, "org:"+org.String()+":read"), false},
		{"a key scoped only to a team", orgKey(org, "team:"+uuid.NewString()+":admin"), false},
		{"a key scoped only to a project", orgKey(org, "project:"+uuid.NewString()+":admin"), false},
		{"a key bound to another organization", orgKey(elsewhere, "org:"+elsewhere.String()+":admin"), false},
		{"a key with a malformed scope", orgKey(org, "org:not-a-uuid:write"), false},
		{"a key with an unknown permission", orgKey(org, "org:"+org.String()+":maintain"), false},
		{"a registration key with a team's admin scope", orgKey(org, "org:"+org.String()+":runner:register", "team:"+uuid.NewString()+":admin"), false},
		{"a key with only a platform scope", orgKey(org, "platform:admin"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			tc.identity(c)
			if got := AuthorizeTokenOrgAdmin(c, org, func(context.Context) (bool, error) { return true, nil }); got != tc.want {
				t.Fatalf("AuthorizeTokenOrgAdmin = %v, want %v", got, tc.want)
			}
			refusal := http.StatusForbidden
			if tc.name == "a key bound to another organization" {
				refusal = http.StatusNotFound
			}
			if !tc.want && (rec.Code != refusal || !c.IsAborted()) {
				t.Errorf("a refusal answered %d (aborted %v), want an aborted %d", rec.Code, c.IsAborted(), refusal)
			}
		})
	}
}

// TokenHoldsOrgAdmin answers for the key's own scope, never for the person who created it.
func TestTokenHoldsOrgAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	org, elsewhere, ownersTeam := uuid.New(), uuid.New(), uuid.New()
	orgKey := func(bound uuid.UUID, scopes ...string) func(*gin.Context) {
		return func(c *gin.Context) {
			c.Set("token_kind", models.APIKeyKindOrg)
			c.Set("token_org_id", bound)
			c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &bound, Scopes: scopes})
		}
	}
	teamToken := func(bound, teamID uuid.UUID, level string) func(*gin.Context) {
		return func(c *gin.Context) {
			c.Set("token_kind", models.APIKeyKindOrg)
			c.Set("token_org_id", bound)
			c.Set("api_key", &models.APIKey{
				Kind: models.APIKeyKindOrg, OrganizationID: &bound, TeamID: &teamID, IsTeamToken: true,
				Scopes: models.StringArray{"team:" + teamID.String() + ":" + level},
			})
		}
	}
	for _, tc := range []struct {
		name     string
		identity func(*gin.Context)
		want     bool
	}{
		{"a session", func(*gin.Context) {}, true},
		{"a user token", func(c *gin.Context) { c.Set("token_kind", models.APIKeyKindUser) }, true},
		{"an admin key", orgKey(org, "org:"+org.String()+":admin"), true},
		{"an unrestricted key", orgKey(org), true},
		{"the owners team token", teamToken(org, ownersTeam, "admin"), true},
		{"a plain team-scoped admin key, not a team token", orgKey(org, "team:"+ownersTeam.String()+":admin"), false},
		{"a team token whose scope is only write", teamToken(org, ownersTeam, "write"), false},
		{"a write key", orgKey(org, "org:"+org.String()+":write"), false},
		{"a read key", orgKey(org, "org:"+org.String()+":read"), false},
		{"a registration key", orgKey(org, "org:"+org.String()+":runner:register"), false},
		{"a team write key", orgKey(org, "team:"+uuid.NewString()+":write"), false},
		{"a write key with an unrelated project admin scope", orgKey(org, "org:"+org.String()+":write", "project:"+uuid.NewString()+":admin"), false},
		{"a write owners-team key with an unrelated project admin scope", orgKey(org, "team:"+ownersTeam.String()+":write", "project:"+uuid.NewString()+":admin"), false},
		{"a key bound to another organization", orgKey(elsewhere, "org:"+elsewhere.String()+":admin"), false},
		{"a key with a malformed scope", orgKey(org, "org:not-a-uuid:admin"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			tc.identity(c)
			if got := TokenHoldsOrgAdmin(c, org); got != tc.want {
				t.Fatalf("TokenHoldsOrgAdmin = %v, want %v", got, tc.want)
			}
		})
	}
}
