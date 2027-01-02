// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A route that makes a token refuses an attribute it does not read and makes no token. Leaving one out
// without a word would give the caller a token that can do more, or lives longer, than they asked for.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestTokenRoutes_RefuseAttributesTheyDoNotRead

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	apihandlers "github.com/michielvha/stackweaver/backend/internal/api/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestTokenRoutes_RefuseAttributesTheyDoNotRead(t *testing.T) {
	f := setupAgentRotateFixture(t)
	users := auth.NewService(repository.NewUserRepository(f.db))
	orgs, teams := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db)
	perms := rbac.NewServiceWithTeams(orgs, teams, repository.NewProjectRepository(f.db))
	pools := &AgentPoolHandlerV2{poolRepo: repository.NewAgentPoolRepository(f.db), apiKeyService: f.keys, authService: users, rbacService: perms}
	agents := NewAgentTokenHandlerV2(f.keys, users, perms, repository.NewAgentPoolRepository(f.db))
	router := gin.New()
	router.Use(testUserAuth())
	router.POST("/api/v2/tokens", NewTokenHandlerV2(f.keys, users).Create)
	router.POST("/api/v2/organizations/:name/authentication-token", NewOrganizationTokenHandlerV2(f.keys, users, perms, orgs).Create)
	router.POST("/api/v2/teams/:id/authentication-token", NewTeamTokenHandlerV2(f.keys, users, perms, teams).Create)
	router.POST("/api/v2/agent-pools/:id/authentication-tokens", agents.Create)
	router.POST("/api/v2/authentication-tokens/:id/actions/rotate", agents.Rotate)
	router.POST("/api/v2/agent-pools/:id/jit-token", pools.JITToken)
	router.POST("/api/v2/settings/api-keys", apihandlers.NewAPIKeyHandler(f.keys, users, nil, perms).CreateAPIKey)

	var org models.Organization
	if err := f.db.Take(&org, "id = ?", f.pool.OrganizationID).Error; err != nil {
		t.Fatal(err)
	}
	var team models.Team
	if err := f.db.Take(&team, "organization_id = ? AND name = 'developers'", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	old, _ := f.mint(t)
	// Before the fixture's own cleanup, which removes the people and the teams these keys point to.
	t.Cleanup(func() { f.db.Where("user_id = ?", f.owner.ID).Delete(&models.APIKey{}) })

	scope := []string{"org:" + org.ID.String() + ":read"}
	for _, tc := range []struct {
		name, path, typ, unknown string
		value                    any
		known                    map[string]any
	}{
		{"personal token with scopes", "/tokens", "tokens", "scopes", scope, map[string]any{"description": "laptop"}},
		{"personal token with another spelling of its expiry", "/tokens", "tokens", "expired-at", "2030-01-01T00:00:00Z", map[string]any{"description": "laptop"}},
		{"organization token", "/organizations/" + org.Name + "/authentication-token", "authentication-tokens", "scopes", scope, map[string]any{"expired-at": "2030-01-01T00:00:00Z"}},
		{"team token", "/teams/" + team.ID.String() + "/authentication-token", "authentication-tokens", "scopes", scope, map[string]any{"expired-at": "2030-01-01T00:00:00Z"}},
		{"agent token", "/agent-pools/" + f.pool.ID.String() + "/authentication-tokens", "authentication-tokens", "expired-at", "2030-01-01T00:00:00Z", map[string]any{"description": "agents"}},
		{"agent token rotation", "/authentication-tokens/" + old.ID.String() + "/actions/rotate", "authentication-tokens", "grace-period", 0, map[string]any{"grace-period-hours": 1}},
		{"just-in-time token", "/agent-pools/" + f.pool.ID.String() + "/jit-token", "agent-jit-tokens", "expires-at", "2030-01-01T00:00:00Z", map[string]any{"expires-in": 60}},
		{"API key", "/settings/api-keys", "api-keys", "expired-at", "2030-01-01T00:00:00Z", map[string]any{"name": "ci", "scopes": scope}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := func() int64 {
				var n int64
				if err := f.db.Model(&models.APIKey{}).Where("user_id = ?", f.owner.ID).Count(&n).Error; err != nil {
					t.Fatal(err)
				}
				return n
			}
			send := func(attrs map[string]any) (int, string) {
				rec := authzRequest(t, router, http.MethodPost, "/api/v2"+tc.path, f.owner.ID,
					map[string]any{"data": map[string]any{"type": tc.typ, "attributes": attrs}})
				return rec.Code, rec.Body.String()
			}
			before := count()
			with := map[string]any{tc.unknown: tc.value}
			for name, value := range tc.known {
				with[name] = value
			}
			if code, body := send(with); code != http.StatusUnprocessableEntity || !strings.Contains(body, "/data/attributes/"+tc.unknown) {
				t.Errorf("with %s = %d, want 422 naming the attribute", tc.unknown, code)
			}
			if after := count(); after != before {
				t.Errorf("the refused request made %d tokens", after-before)
			}
			if code, body := send(tc.known); code != http.StatusCreated {
				t.Errorf("without it = %d %s, want 201", code, body)
			}
		})
	}
}
