// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An organization has one organization token and one audit trail token, and a team one team token,
// also when two regenerations overlap (C-02 in docs/internal/analysis/lost-update-race-audit.md). A
// rotated agent token's expiry never moves later (E-07).
//
//	go test -tags integration -count=1 ./internal/services/apikey/ -run 'TestTokenRace'

//go:build integration

package apikey

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestTokenRace(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Fatal("TEST_DATABASE_URL is not set: without a database this proves nothing about overlapping regenerations")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: "tokenrace-" + sfx}
	user := &models.User{ID: uuid.New(), ZitadelSubject: "tokenrace-" + sfx, Email: "tokenrace-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "tokenrace"}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.APIKey{})
		db.Where("id = ?", team.ID).Delete(&models.Team{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	for _, row := range []any{org, user, team} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	keys := repository.NewAPIKeyRepository(db)
	svc := NewService(keys, nil, nil, nil)

	for _, tc := range []struct {
		column string
		create func() (*models.APIKey, string, error)
	}{
		{"is_org_token", func() (*models.APIKey, string, error) { return svc.CreateOrganizationToken(user.ID, org.ID, nil) }},
		{"is_audit_token", func() (*models.APIKey, string, error) { return svc.CreateAuditTrailToken(user.ID, org.ID, nil) }},
		{"is_team_token", func() (*models.APIKey, string, error) { return svc.CreateTeamToken(user.ID, team.ID, org.ID, nil) }},
	} {
		t.Run(tc.column, func(t *testing.T) {
			// The second regeneration starts once the first has revoked the old token and before it
			// stores its own. The first goes on once the second has finished or waits for it.
			second := make(chan error, 1)
			var fired atomic.Bool
			name := "test:second-regeneration:" + tc.column
			if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) {
				if _, ok := tx.Statement.Dest.(*models.APIKey); !ok || !fired.CompareAndSwap(false, true) {
					return
				}
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					_, _, err := tc.create()
					second <- err
				}()
				waitUntilDoneOrBlocked(t, db, dbtest.BackendPID(t, tx.Session(&gorm.Session{NewDB: true})), finished)
			}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Callback().Create().Remove(name) }()
			if _, _, err := tc.create(); err != nil {
				t.Fatalf("the first regeneration: %v", err)
			}
			if err := <-second; err != nil {
				t.Fatalf("the second regeneration: %v", err)
			}
			var n int64
			if err := db.Model(&models.APIKey{}).Where("organization_id = ? AND "+tc.column, org.ID).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%d valid tokens after two regenerations, want 1", n)
			}
		})
	}

	t.Run("a failed regeneration keeps the old token", func(t *testing.T) {
		_, old, err := svc.CreateOrganizationToken(user.ID, org.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		refused := errors.New("the insert is refused")
		const name = "test:refuse-insert"
		if err := db.Callback().Create().Before("gorm:create").Register(name, func(tx *gorm.DB) { _ = tx.AddError(refused) }); err != nil {
			t.Fatal(err)
		}
		_, _, err = svc.CreateOrganizationToken(user.ID, org.ID, nil)
		_ = db.Callback().Create().Remove(name)
		if !errors.Is(err, refused) {
			t.Fatalf("the regeneration returned %v, want the refused insert", err)
		}
		if _, err := svc.VerifyAPIKey(old); err != nil {
			t.Errorf("the old token no longer authenticates: %v", err)
		}
	})

	t.Run("a rotation never moves an expiry later", func(t *testing.T) {
		old := &models.APIKey{UserID: &user.ID, Name: "agent", Kind: models.APIKeyKindOrg, KeyHash: uuid.NewString(), KeyPrefix: "tfe-race", OrganizationID: &org.ID, IsAgentToken: true}
		if err := db.Create(old).Error; err != nil {
			t.Fatal(err)
		}
		soon := time.Now().UTC().Add(time.Minute).Truncate(time.Second)
		holder := dbtest.HoldRow(t, db, "api_keys", old.ID, "expires_at = ?", soon)
		var err error
		holder.CommitBehind(t, db, func() {
			replacement := &models.APIKey{UserID: &user.ID, Name: "agent 2", Kind: models.APIKeyKindOrg, KeyHash: uuid.NewString(), KeyPrefix: "tfe-race", OrganizationID: &org.ID, IsAgentToken: true}
			err = keys.RotateAgentToken(old.ID, replacement, soon.Add(time.Hour))
		})
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		if err := db.Model(&models.APIKey{}).Where("id = ? AND expires_at = ?", old.ID, soon).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Error("the second rotation moved the retired token's expiry later")
		}
	})
}

// waitUntilDoneOrBlocked returns once done is closed or a backend waits on a lock holderPID holds.
func waitUntilDoneOrBlocked(t *testing.T, db *gorm.DB, holderPID int, done <-chan struct{}) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		select {
		case <-done:
			return
		default:
		}
		var waiting int
		if err := db.Raw("SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", holderPID).Scan(&waiting).Error; err != nil {
			t.Errorf("reading the lock waits: %v", err)
			return
		}
		if waiting > 0 {
			return
		}
	}
	t.Error("the second regeneration neither finished nor waited")
}
