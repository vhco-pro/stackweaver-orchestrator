// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the registration invariant (#933, D1, AC65): POST /runner/register succeeds
// only with a pool-bound agent token for that pool or an organization key carrying runner:register
// on the pool's organization (the hosted registration identity joins in a later task). Every other
// key is refused with 403 and leaves no runner row behind. A binding that cannot be read is refused
// by poolBindingVerdict, which TestPoolBindingVerdict covers.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestRegisterAuthz

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// registerRouter mounts Register behind a stand-in for AuthMiddleware that establishes the key the
// X-Test-Key header names exactly as the real one does (auth.establishAPIKey).
func (f *agentPrepFixture) registerRouter(owner uuid.UUID) *gin.Engine {
	svc := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	h := &RunnerAgentHandler{
		db:            f.db,
		runnerRepo:    repository.NewRunnerRepository(f.db),
		poolRepo:      repository.NewAgentPoolRepository(f.db),
		apiKeyService: svc,
		rbacService:   rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		key := f.keys[c.GetHeader("X-Test-Key")]
		if key == nil {
			c.Next()
			return
		}
		if key.ID == uuid.Nil {
			key.ID = uuid.New()
		}
		c.Set("auth_method", "api_key")
		c.Set("api_key", key)
		c.Set("api_key_id", key.ID)
		c.Set("api_key_scopes", []string(key.Scopes))
		c.Set("token_kind", key.Kind)
		if key.UserID != nil {
			c.Set("user_id", *key.UserID)
		}
		c.Next()
	})
	r.POST("/api/v2/runner/register", h.Register)
	return r
}

func TestRegisterAuthz(t *testing.T) {
	f := setupAgentPrepFixture(t)
	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "regauthz-" + sfx, Email: "regauthz-" + sfx + "@test.local"}
	if err := f.db.Create(owner).Error; err != nil {
		t.Fatal(err)
	}
	// member belongs to the organization without permission to manage its agent pools.
	member := &models.User{ID: uuid.New(), ZitadelSubject: "regauthz-m-" + sfx, Email: "regauthz-m-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	readers := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "readers-" + sfx}
	for _, row := range []any{
		member, owners, readers,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: readers.ID, UserID: member.ID},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("team_id IN ?", []uuid.UUID{owners.ID, readers.ID}).Delete(&models.TeamMember{})
		f.db.Where("id IN ?", []uuid.UUID{owners.ID, readers.ID}).Delete(&models.Team{})
		f.db.Where("user_id IN ?", []uuid.UUID{owner.ID, member.ID}).Delete(&models.OrganizationMember{})
		f.db.Where("id IN ?", []uuid.UUID{owner.ID, member.ID}).Delete(&models.User{})
	})
	r := f.registerRouter(owner.ID)
	org := f.orgA.String()

	refused := map[string]*models.APIKey{
		"a key with no scopes":         {Kind: models.APIKeyKindOrg, OrganizationID: &f.orgA, UserID: &owner.ID},
		"a wildcard key":               {Kind: models.APIKeyKindOrg, Scopes: models.StringArray{"*"}, OrganizationID: &f.orgA, UserID: &owner.ID},
		"a platform:admin user token":  {Kind: models.APIKeyKindUser, Scopes: models.StringArray{"platform:admin"}, UserID: &owner.ID},
		"an organization admin token":  {Kind: models.APIKeyKindOrg, Scopes: models.StringArray{"org:" + org + ":admin"}, OrganizationID: &f.orgA, UserID: &owner.ID},
		"a user token naming register": {Kind: models.APIKeyKindUser, Scopes: models.StringArray{"org:" + org + ":runner:register"}, UserID: &owner.ID},
		"a runner token":               {Kind: models.APIKeyKindOrg, Scopes: models.StringArray{"runner:" + f.runnerA1.ID.String() + ":heartbeat", "runner:" + f.runnerA1.ID.String() + ":jobs"}, OrganizationID: &f.orgA, UserID: &owner.ID},
		"a job token":                  {Kind: models.APIKeyKindJob, Scopes: models.StringArray{"job:ansible_job:" + uuid.NewString() + ":*"}, OrganizationID: &f.orgA},
	}
	for name, key := range refused {
		t.Run(name, func(t *testing.T) {
			f.keys["k"] = key
			runnerName := "regauthz-" + uuid.NewString()[:8]
			rec := runnerDo(t, r, "k", http.MethodPost, "/api/v2/runner/register", map[string]any{"agent_pool_id": f.poolA.String(), "name": runnerName, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities})
			if rec.Code != http.StatusForbidden {
				t.Errorf("register: status %d, want 403 (%s)", rec.Code, rec.Body.String())
			}
			var n int64
			f.db.Model(&models.Runner{}).Where("name = ?", runnerName).Count(&n)
			if n != 0 {
				t.Errorf("a refused registration left %d runner row(s)", n)
			}
		})
	}

	t.Run("an organization key carrying runner:register", func(t *testing.T) {
		key := &models.APIKey{Name: "regauthz-ok-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "x", KeyPrefix: "tfe-" + sfx[:4], Scopes: models.StringArray{"org:" + org + ":runner:register"}, OrganizationID: &f.orgA, UserID: &owner.ID}
		if err := f.db.Create(key).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
		f.keys["k"] = key
		runnerName := "regauthz-ok-" + uuid.NewString()[:8]
		rec := runnerDo(t, r, "k", http.MethodPost, "/api/v2/runner/register", map[string]any{"agent_pool_id": f.poolA.String(), "name": runnerName, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities})
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("register: status %d, want success (%s)", rec.Code, rec.Body.String())
		}
		var runner models.Runner
		if err := f.db.First(&runner, "name = ?", runnerName).Error; err != nil {
			t.Fatalf("no runner row after a successful registration: %v", err)
		}
		t.Cleanup(func() {
			f.db.Where("scopes::text LIKE ?", "%runner:"+runner.ID.String()+":%").Delete(&models.APIKey{})
			f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
		})
		// The launcher token registration issued carries the pool, the mark RunnerAuth trusts.
		var token models.APIKey
		if err := f.db.First(&token, "scopes::text LIKE ?", "%runner:"+runner.ID.String()+":%").Error; err != nil {
			t.Fatalf("no launcher token after a successful registration: %v", err)
		}
		if token.AgentPoolID == nil || *token.AgentPoolID != f.poolA {
			t.Errorf("launcher token pool = %v, want %s", token.AgentPoolID, f.poolA)
		}
	})

	// A registration key stands for its owner: one whose owner may not manage the agent pools
	// registers nothing, however it was created. The key is stored, so nothing but that check
	// stands between it and a registration.
	t.Run("a stored registration key of a member without manage-agent-pools", func(t *testing.T) {
		key := &models.APIKey{Name: "regauthz-member-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "z", KeyPrefix: "tfe-m" + sfx[:3], Scopes: models.StringArray{"org:" + org + ":runner:register"}, OrganizationID: &f.orgA, UserID: &member.ID}
		if err := f.db.Create(key).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
		f.keys["k"] = key
		runnerName := "regauthz-member-" + uuid.NewString()[:8]
		rec := runnerDo(t, r, "k", http.MethodPost, "/api/v2/runner/register", map[string]any{"agent_pool_id": f.poolA.String(), "name": runnerName, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities})
		var n int64
		f.db.Model(&models.Runner{}).Where("name = ?", runnerName).Count(&n)
		if n != 0 {
			var runner models.Runner
			if f.db.First(&runner, "name = ?", runnerName).Error == nil {
				f.db.Where("scopes::text LIKE ?", "%runner:"+runner.ID.String()+":%").Delete(&models.APIKey{})
				f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
			}
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("register: status %d, want 403 (%s)", rec.Code, rec.Body.String())
		}
		if n != 0 {
			t.Errorf("a refused registration left %d runner row(s)", n)
		}
	})

	t.Run("an agent token of the pool, whatever its creator may do now", func(t *testing.T) {
		key := &models.APIKey{Name: "regauthz-agent-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "y", KeyPrefix: "tfe-a" + sfx[:3], Scopes: models.StringArray{"org:" + org + ":runner:register"}, OrganizationID: &f.orgA, UserID: &member.ID, IsAgentToken: true, AgentPoolID: &f.poolA}
		if err := f.db.Create(key).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", key.ID).Delete(&models.APIKey{}) })
		f.keys["k"] = key
		runnerName := "regauthz-agent-" + uuid.NewString()[:8]
		rec := runnerDo(t, r, "k", http.MethodPost, "/api/v2/runner/register", map[string]any{"agent_pool_id": f.poolA.String(), "name": runnerName, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities})
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("register: status %d, want success (%s)", rec.Code, rec.Body.String())
		}
		var runner models.Runner
		if err := f.db.First(&runner, "name = ?", runnerName).Error; err != nil {
			t.Fatalf("no runner row after a successful registration: %v", err)
		}
		t.Cleanup(func() {
			f.db.Where("scopes::text LIKE ?", "%runner:"+runner.ID.String()+":%").Delete(&models.APIKey{})
			f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
		})
	})
}

// A pool's agent token takes over a launcher name only within its own pool; a name held by another
// pool's launcher answers 409 and leaves that launcher and its token as they were.
func TestRegisterAuthz_PoolTokenKeepsToItsPoolsLaunchers(t *testing.T) {
	f := setupAgentPrepFixture(t)
	sfx := uuid.NewString()[:8]
	other := &models.AgentPool{ID: uuid.New(), OrganizationID: f.orgA, Name: "other-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "regpool-" + sfx, Email: "regpool-" + sfx + "@test.local"}
	for _, row := range []any{other, owner} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	key := &models.APIKey{Name: "regpool-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "p" + sfx, KeyPrefix: "tfe-p" + sfx[:3], Scopes: models.StringArray{"org:" + f.orgA.String() + ":runner:register"}, OrganizationID: &f.orgA, UserID: &owner.ID, IsAgentToken: true, AgentPoolID: &other.ID}
	held := runnerTokenFor(f.runnerA1)
	held.Name, held.Kind, held.KeyHash, held.KeyPrefix, held.UserID = "held-"+sfx, models.APIKeyKindOrg, "h"+sfx, "tfe-h"+sfx[:3], &owner.ID
	for _, row := range []any{key, held} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	name := "regpool-" + sfx
	t.Cleanup(func() {
		var ids []uuid.UUID
		f.db.Model(&models.Runner{}).Where("name IN ?", []string{name, "jit-" + name}).Pluck("id", &ids)
		for _, id := range ids {
			f.db.Where("scopes::text LIKE ?", "%runner:"+id.String()+":%").Delete(&models.APIKey{})
			f.db.Where("id = ?", id).Delete(&models.Runner{})
		}
		f.db.Where("scopes::text LIKE ?", "%runner:"+f.runnerA1.ID.String()+":%").Delete(&models.APIKey{})
		f.db.Where("id = ?", key.ID).Delete(&models.APIKey{})
		f.db.Where("id = ?", other.ID).Delete(&models.AgentPool{})
		f.db.Where("id = ?", owner.ID).Delete(&models.User{})
	})
	// The just-in-time and organization keys below act for an owner of the organization.
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	orgKey := &models.APIKey{Name: "regpool-org-" + sfx, Kind: models.APIKeyKindOrg, KeyHash: "o" + sfx, KeyPrefix: "tfe-o" + sfx[:3], Scopes: key.Scopes, OrganizationID: &f.orgA, UserID: &owner.ID}
	for _, row := range []any{
		ownersTeam, orgKey, &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", ownersTeam.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", ownersTeam.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", owner.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", orgKey.ID).Delete(&models.APIKey{})
		f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("agent_pool_id", f.poolA)
	})
	r := f.registerRouter(owner.ID)
	f.keys["k"] = key
	register := func(runnerName string) int {
		return runnerDo(t, r, "k", http.MethodPost, "/api/v2/runner/register", map[string]any{"agent_pool_id": other.ID.String(), "name": runnerName, "tofu_version": "1.9.0", "capabilities": jobTokenCapabilities}).Code
	}

	if code := register(f.runnerA1.Name); code != http.StatusConflict {
		t.Errorf("registering the name of another pool's launcher = %d, want 409", code)
	}
	// A refused registration leaves a just-in-time token unused.
	jit, _, err := apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil).CreateJITToken(t.Context(), owner.ID, other.ID, f.orgA, time.Hour, models.JITMintedWithPersonal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", jit.ID).Delete(&models.APIKey{}) })
	f.keys["k"] = jit
	if code := register(f.runnerA1.Name); code != http.StatusConflict {
		t.Errorf("the same with a just-in-time token = %d, want 409", code)
	}
	if code := register("jit-" + name); code != http.StatusCreated && code != http.StatusOK {
		t.Errorf("the just-in-time token after a refusal = %d, want it still usable", code)
	}
	f.keys["k"] = key
	var runner models.Runner
	if err := f.db.First(&runner, "id = ?", f.runnerA1.ID).Error; err != nil {
		t.Fatal(err)
	}
	if runner.AgentPoolID == nil || *runner.AgentPoolID != f.poolA {
		t.Errorf("the other pool's launcher moved to pool %v", runner.AgentPoolID)
	}
	var tokens int64
	f.db.Model(&models.APIKey{}).Where("id = ?", held.ID).Count(&tokens)
	if tokens != 1 {
		t.Error("the other pool's launcher lost its token")
	}

	if code := register(name); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("registering a free name = %d", code)
	}
	if code := register(name); code != http.StatusOK {
		t.Errorf("registering the pool's own launcher again = %d, want 200", code)
	}

	// An organization key, bound to no pool, may move a launcher between pools.
	f.keys["k"] = orgKey
	if code := register(f.runnerA1.Name); code != http.StatusOK {
		t.Errorf("moving a launcher with an organization key = %d, want 200", code)
	}
}
