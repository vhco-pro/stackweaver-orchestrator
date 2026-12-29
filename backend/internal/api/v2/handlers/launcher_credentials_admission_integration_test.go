// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a launcher credential is admitted to: registration, the queue depth and just-in-time minting,
// for each kind of credential, through the authentication the server uses. The level of an organization
// key decides none of it (#1481, AC-08).
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestLauncherCredentials

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestLauncherCredentials_KeepTheirAdmission(t *testing.T) {
	f := setupAgentPrepFixture(t)
	owner := f.operatorOwner(t)
	member := f.orgUser(t, "launchercred-member-")
	// A member of the organization is in one of its teams.
	sfx := uuid.NewString()[:8]
	readers := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "readers-" + sfx}
	if err := f.db.Create(readers).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", readers.ID).Delete(&models.Team{}) })
	f.join(t, readers.ID, member)
	otherPool, foreignPool := *f.runnerA3.AgentPoolID, *f.runnerB1.AgentPoolID

	users, orgs := repository.NewUserRepository(f.db), repository.NewOrganizationRepository(f.db)
	teams, projects := repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), orgs, projects, teams)
	perms := rbac.NewServiceWithTeams(orgs, teams, projects)
	authService := auth.NewService(users)
	authService.SetAPIKeyService(keys)
	pools := &AgentPoolHandlerV2{
		poolRepo: repository.NewAgentPoolRepository(f.db), apiKeyService: keys, runnerRepo: repository.NewRunnerRepository(f.db),
		rbacService: perms, authService: authService, orgResolver: middleware.NewDBOrgResolver(f.db),
	}
	runners := NewRunnerAgentHandlerWithRepos(repository.NewRunnerRepository(f.db), nil, repository.NewAgentPoolRepository(f.db), keys,
		nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, f.db)
	runners.SetRBACService(perms)
	r := gin.New()
	r.Use(authService.AuthenticateMiddleware())
	r.POST("/api/v2/agent-pools/:id/jit-token", pools.JITToken)
	r.GET("/api/v2/agent-pools/:id/queue-depth", pools.QueueDepth)
	r.POST("/api/v2/runner/register", runners.Register)
	t.Cleanup(func() {
		f.db.Where("user_id IN ?", []uuid.UUID{owner, member}).Delete(&models.APIKey{})
		f.db.Where("name LIKE ?", "launchercred-"+sfx+"-%").Delete(&models.Runner{})
	})

	do := func(token, method, path string, body any) int {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			if payload, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code
	}
	register := func(token string, pool uuid.UUID) int {
		t.Helper()
		name := "launchercred-" + sfx + "-" + uuid.NewString()[:8]
		code := do(token, http.MethodPost, "/api/v2/runner/register", map[string]any{
			"agent_pool_id": pool.String(), "name": name, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities,
		})
		var n int64
		if err := f.db.Model(&models.Runner{}).Where("name = ?", name).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if stored := n == 1; stored != (code == http.StatusCreated) {
			t.Errorf("register answered %d and stored %d launchers", code, n)
		}
		return code
	}
	depth := func(token string, pool uuid.UUID) int {
		t.Helper()
		return do(token, http.MethodGet, "/api/v2/agent-pools/"+pool.String()+"/queue-depth", nil)
	}
	mint := func(token string, pool uuid.UUID) int {
		t.Helper()
		return do(token, http.MethodPost, "/api/v2/agent-pools/"+pool.String()+"/jit-token", nil)
	}

	scope := func(permission string) string { return "org:" + f.orgA.String() + ":" + permission }
	key := func(user uuid.UUID, scopes ...string) string {
		t.Helper()
		_, token, err := keys.CreateAPIKey(user, "launchercred-"+uuid.NewString()[:8], scopes, nil)
		if err != nil {
			t.Fatalf("mint a key with %v: %v", scopes, err)
		}
		return token
	}
	agentToken := func(user, pool uuid.UUID) string {
		t.Helper()
		_, token, err := keys.CreateAgentToken(user, pool, f.orgA, "launchercred-"+uuid.NewString()[:8])
		if err != nil {
			t.Fatalf("mint an agent token: %v", err)
		}
		return token
	}
	_, personal, err := keys.CreateUserToken(owner, "launchercred-"+sfx, nil)
	if err != nil {
		t.Fatalf("mint a personal token: %v", err)
	}
	_, jit, err := keys.CreateJITToken(t.Context(), owner, f.poolA, f.orgA, time.Hour, models.JITMintedWithPersonal)
	if err != nil {
		t.Fatalf("mint a just-in-time token: %v", err)
	}
	registration := key(owner, scope("runner:register"))

	const created, ok, forbidden, missing = http.StatusCreated, http.StatusOK, http.StatusForbidden, http.StatusNotFound
	for _, tc := range []struct {
		name  string
		token string
		pool  uuid.UUID
		// The answers of the queue depth, of minting and of registration, asked in this order because a
		// registration uses a just-in-time token up.
		depth, mint, register int
	}{
		{"an agent token of the pool", agentToken(owner, f.poolA), f.poolA, ok, created, created},
		{"an agent token of another pool", agentToken(owner, otherPool), f.poolA, forbidden, forbidden, forbidden},
		{"a key with Launcher registration", registration, f.poolA, ok, created, created},
		{"the same key with read", key(owner, scope("runner:register"), scope("read")), f.poolA, ok, created, created},
		{"the same key with write", key(owner, scope("runner:register"), scope("write")), f.poolA, ok, created, created},
		{"the same key with admin", key(owner, scope("runner:register"), scope("admin")), f.poolA, ok, created, created},
		{"a write key without Launcher registration", key(owner, scope("write")), f.poolA, forbidden, forbidden, forbidden},
		{"an admin key without Launcher registration", key(owner, scope("admin")), f.poolA, forbidden, forbidden, forbidden},
		{"Launcher registration and a pool of another organization", registration, foreignPool, missing, missing, forbidden},
		{"Launcher registration of an owner who lost the permission", key(member, scope("runner:register")), f.poolA, forbidden, forbidden, forbidden},
		{"the same key with admin of an owner who lost the permission", key(member, scope("runner:register"), scope("admin")), f.poolA, forbidden, forbidden, forbidden},
		{"a person who manages agent pools", personal, f.poolA, ok, created, forbidden},
		{"a just-in-time token, which mints no other", jit, f.poolA, ok, forbidden, created},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := depth(tc.token, tc.pool); got != tc.depth {
				t.Errorf("queue depth = %d, want %d", got, tc.depth)
			}
			if got := mint(tc.token, tc.pool); got != tc.mint {
				t.Errorf("just-in-time minting = %d, want %d", got, tc.mint)
			}
			if got := register(tc.token, tc.pool); got != tc.register {
				t.Errorf("registration = %d, want %d", got, tc.register)
			}
		})
	}
}
