// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package auth

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// TestIdentityRecording_StalledAuditInsertEndedByTransactionTimeout: a recording whose audit insert
// is held behind another transaction's chain lock is ended by PostgreSQL five seconds after its arming
// statement, with the server's default transaction_timeout at 0 and at sixty seconds, which releases
// the fence lock so another replica can take over once the lease expires (#1128, D3 Record, AC-13).
func TestIdentityRecording_StalledAuditInsertEndedByTransactionTimeout(t *testing.T) {
	for _, serverDefault := range []string{"0", "60s"} {
		t.Run("default "+serverDefault, func(t *testing.T) {
			r := newAuditRig(t)
			if err := r.db.Exec(`ALTER DATABASE "` + currentDatabase(t, r) + `" SET transaction_timeout = '` + serverDefault + `'`).Error; err != nil {
				t.Fatalf("setting the default: %v", err)
			}
			// New connections take the database default.
			sqlDB, _ := r.db.DB()
			sqlDB.SetMaxIdleConns(0)
			sqlDB.SetMaxIdleConns(2)

			r.repo.Lease = 3 * time.Second
			o := r.org(t)
			u := r.user(t, "stall-"+uuid.NewString()[:6])
			r.create(t, &models.OrganizationMember{OrganizationID: o.ID, UserID: u.ID})
			must(t)(r.keys.CreateAPIKey(u.ID, "k", []string{"org:" + o.ID.String() + ":read"}, nil))

			// The barrier: an ordinary audit write to the organization holds its chain lock.
			ordinary := r.db.Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
			oid, ref := o.ID, "barrier-"+uuid.NewString()[:8]
			if err := r.recorder.WithTx(ordinary).Record(t.Context(), coreaudit.Event{
				Action: "workspace.updated", ResourceType: "workspace", Category: coreaudit.CategoryResource,
				OrganizationID: &oid, ResourceRef: &ref,
			}); err != nil {
				ordinary.Rollback()
				t.Fatal(err)
			}
			defer ordinary.Rollback()

			token, ok, err := r.repo.Acquire(t.Context())
			if err != nil || !ok {
				t.Fatalf("acquire: %v %v", ok, err)
			}
			zs := "USER_STATE_INACTIVE"
			v := repository.IdentityVerdict{UserID: u.ID, State: models.IdentityStateDeactivated, ZitadelState: &zs}
			audit := identityAuditor(r.recorder)
			v.OnTransition = func(tx *gorm.DB) error { return audit(t.Context(), tx, uuid.New(), v) }
			start := time.Now()
			_, err = r.repo.RecordVerdict(t.Context(), token, v)
			took := time.Since(start)
			if err == nil {
				t.Fatal("the stalled recording committed")
			}
			if !strings.Contains(err.Error(), "transaction timeout") {
				t.Errorf("the recording ended with %v, want the server's transaction timeout", err)
			}
			if took < 4500*time.Millisecond || took >= 5900*time.Millisecond {
				t.Errorf("the recording ended after %s, want about five seconds", took)
			}
			if st, _ := r.repo.Standing(t.Context(), u.ID); st.State != models.IdentityStateActive {
				t.Errorf("the ended recording left state %q", st.State)
			}
			// The fence lock is gone: once the lease expires another replica takes it at once.
			time.Sleep(r.repo.Lease)
			tookOver := time.Now()
			if _, ok, err := r.repo.Acquire(t.Context()); err != nil || !ok {
				t.Fatalf("the takeover failed: %v %v", ok, err)
			}
			if d := time.Since(tookOver); d > time.Second {
				t.Errorf("the takeover waited %s", d)
			}
		})
	}
}

func currentDatabase(t *testing.T, r *auditRig) string {
	t.Helper()
	var name string
	if err := r.db.Raw(`SELECT current_database()`).Scan(&name).Error; err != nil {
		t.Fatal(err)
	}
	return name
}
