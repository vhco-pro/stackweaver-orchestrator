// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package apikey

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestPersonalKeyClasses mints every kind of key with its real constructor and checks that
// IsPersonal gives each its class in D1, and that PersonalKeyScope selects exactly the keys IsPersonal
// marks personal (#1128, D1, AC-04). It runs on a throwaway database migrated as the API starts,
// because the scope reads every key in the table.
func TestPersonalKeyClasses(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is not set: this test creates a throwaway database on that server")
	}
	db := dbtest.Throwaway(t, "sw_personal_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err := schema.Migrate(t.Context(), db, schema.Options{}); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	orgRepo := repository.NewOrganizationRepository(db)
	svc := NewService(repository.NewAPIKeyRepository(db), orgRepo, repository.NewProjectRepository(db), repository.NewTeamRepository(db))

	user := models.User{ID: uuid.New(), Email: "personal@example.test", Username: "personal"}
	org := models.Organization{ID: uuid.New(), Name: "personal-" + uuid.NewString()[:8]}
	team := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "deploy"}
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "pool"}
	for _, row := range []any{&user, &org, &models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID}, &team, &pool} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	must := func(k *models.APIKey, _ string, err error) *models.APIKey {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	orgID := org.ID.String()
	runner := uuid.New()
	expired := time.Now().Add(-time.Hour)

	type minted struct {
		name     string
		key      *models.APIKey
		origin   string // "" for no origin row
		personal bool
	}
	keys := []minted{
		{"user token", must(svc.CreateUserToken(user.ID, "user", nil)), "", true},
		{"expired user token", must(svc.CreateUserToken(user.ID, "old", &expired)), "", true},
		{"Settings key", must(svc.CreateAPIKey(user.ID, "read", []string{"org:" + orgID + ":read"}, nil)), "", true},
		{"Settings key with runner:register", must(svc.CreateAPIKey(user.ID, "register", []string{"org:" + orgID + ":runner:register"}, nil)), "", true},
		{"organization token", must(svc.CreateOrganizationToken(user.ID, org.ID, nil)), "", false},
		{"team token", must(svc.CreateTeamToken(user.ID, team.ID, org.ID, nil)), "", false},
		{"audit-trail token", must(svc.CreateAuditTrailToken(user.ID, org.ID, nil)), "", false},
		{"agent token", must(svc.CreateAgentToken(user.ID, pool.ID, org.ID, "agent")), "", false},
		{"launcher token", must(svc.CreateRunnerToken(user.ID, runner, org.ID, pool.ID, "launcher")), "", false},
		{"just-in-time token minted with an agent token", must(svc.CreateJITToken(t.Context(), user.ID, pool.ID, org.ID, time.Hour, models.JITMintedWithAgentToken)), models.JITMintedWithAgentToken, false},
		{"just-in-time token minted with a personal key", must(svc.CreateJITToken(t.Context(), user.ID, pool.ID, org.ID, time.Hour, models.JITMintedWithPersonal)), models.JITMintedWithPersonal, true},
		{"hosted launcher token", must(svc.CreateHostedRunnerToken(uuid.New(), "hosted")), "", false},
	}
	hosted, err := svc.UpsertHostedSecret("hosted-secret", "tfe-hosted-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"hosted registration secret", hosted, "", false})
	job, _, err := svc.CreateJobToken(org.ID, &pool.ID, JobPrincipal{Kind: models.JobTypeTofuRun, JobID: "run-personal0000", Attempt: 1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"job token", job, "", false})
	// The job's registry token returns only its raw value; its row is found by its prefix.
	registryRaw, err := svc.CreateJobRegistryToken(org.ID, pool.ID, models.JobTypeTofuRun, "run-personal0000", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var registry models.APIKey
	if err := db.Where("key_prefix = ?", GetKeyPrefix(registryRaw)).First(&registry).Error; err != nil {
		t.Fatalf("finding the job registry token: %v", err)
	}
	keys = append(keys, minted{"job registry token", &registry, "", false})
	// A launcher token persisted without a pool, as registrations before pool binding left them.
	poolless := &models.APIKey{
		UserID: &user.ID, Name: "pool-less launcher", Kind: models.APIKeyKindOrg, KeyHash: "x", KeyPrefix: "tfe-poolless",
		OrganizationID: &org.ID, Scopes: models.StringArray{"runner:" + runner.String() + ":heartbeat", "runner:" + runner.String() + ":jobs"},
	}
	if err := db.Create(poolless).Error; err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"pool-less launcher token", poolless, "", false})
	// A key made on request before launcher scopes were reserved for registration can hold one beside
	// an organization scope. It is no launcher's token, so it follows its owner.
	mixed := &models.APIKey{
		UserID: &user.ID, Name: "mixed", Kind: models.APIKeyKindOrg, KeyHash: "x", KeyPrefix: "tfe-mixed",
		OrganizationID: &org.ID, Scopes: models.StringArray{"org:" + orgID + ":write", "runner:" + runner.String() + ":heartbeat"},
	}
	if err := db.Create(mixed).Error; err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"key that mixes a launcher and an organization scope", mixed, "", true})
	// A state-recovery token acts for its operator for fifteen minutes (R-22 F-02).
	recovery, _, err := PrepareStateRecoveryToken(StateRecoveryPrincipal{
		WorkspaceID: "ws-personal0000", OperationID: uuid.New(), OperatorID: user.ID, OrganizationID: org.ID,
	}, time.Now().Add(15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(recovery).Error; err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"state-recovery token", recovery, "", true})
	// A just-in-time token minted before origins were recorded has no origin row.
	originless := must(svc.CreateJITToken(t.Context(), user.ID, pool.ID, org.ID, time.Hour, models.JITMintedWithAgentToken))
	if err := db.Where("api_key_id = ?", originless.ID).Delete(&models.JITTokenOrigin{}).Error; err != nil {
		t.Fatal(err)
	}
	keys = append(keys, minted{"just-in-time token without an origin row", originless, "", true})

	var want []uuid.UUID
	for _, k := range keys {
		got, err := JITOrigin(t.Context(), db, k.key.ID)
		if err != nil {
			t.Fatalf("reading the origin of %s: %v", k.name, err)
		}
		if (got == nil) != (k.origin == "") || (got != nil && got.MintedWith != k.origin) {
			t.Fatalf("JITOrigin(%s) = %+v, want minted_with %q", k.name, got, k.origin)
		}
		if p, err := svc.KeyIsPersonal(t.Context(), k.key); err != nil || p != k.personal {
			t.Errorf("KeyIsPersonal(%s) = %v, %v; want %v", k.name, p, err, k.personal)
		}
		if p := IsPersonal(k.key, got); p != k.personal {
			t.Errorf("IsPersonal(%s) = %v, want %v", k.name, p, k.personal)
		}
		if k.personal {
			want = append(want, k.key.ID)
		}
	}

	var selected []uuid.UUID
	if err := PersonalKeyScope(db.Model(&models.APIKey{})).Pluck("api_keys.id", &selected).Error; err != nil {
		t.Fatalf("PersonalKeyScope: %v", err)
	}
	slices.SortFunc(want, func(a, b uuid.UUID) int { return compareUUID(a, b) })
	slices.SortFunc(selected, func(a, b uuid.UUID) int { return compareUUID(a, b) })
	if !slices.Equal(want, selected) {
		names := map[uuid.UUID]string{}
		for _, k := range keys {
			names[k.key.ID] = k.name
		}
		label := func(ids []uuid.UUID) []string {
			out := make([]string, len(ids))
			for i, id := range ids {
				out[i] = names[id]
			}
			return out
		}
		t.Fatalf("PersonalKeyScope selected %v, want %v", label(selected), label(want))
	}

	// A failed origin insert leaves no token behind: the key and its origin commit together.
	var before int64
	db.Model(&models.APIKey{}).Where("is_jit_token").Count(&before)
	if _, _, err := svc.CreateJITToken(t.Context(), user.ID, pool.ID, org.ID, time.Hour, "neither"); err == nil {
		t.Fatal("minting with an invalid origin succeeded")
	}
	var after int64
	db.Model(&models.APIKey{}).Where("is_jit_token").Count(&after)
	if after != before {
		t.Fatalf("a failed origin insert left %d just-in-time token(s) behind", after-before)
	}

	// Deleting a key deletes its origin.
	doomed := must(svc.CreateJITToken(t.Context(), user.ID, pool.ID, org.ID, time.Hour, models.JITMintedWithPersonal))
	if err := db.Where("id = ?", doomed.ID).Delete(&models.APIKey{}).Error; err != nil {
		t.Fatal(err)
	}
	if o, err := JITOrigin(t.Context(), db, doomed.ID); err != nil || o != nil {
		t.Fatalf("the origin of a deleted key = %+v, %v; want none", o, err)
	}
}

func compareUUID(a, b uuid.UUID) int {
	for i := range a {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	return 0
}
