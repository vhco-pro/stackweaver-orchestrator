// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"context"
	"database/sql"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The audit 503s (audit feature 1a, D2 and D4): a verification that cannot finish within its time
// budget, and a cache drop whose refusal cannot be recorded. Each is prepared in the case's own
// database copy.

// holdAuditLogs holds ACCESS EXCLUSIVE on audit_logs in the case's copy until the case ends, so a
// verification waits on it past its budget (half the default 30-second write timeout).
func holdAuditLogs(t *testing.T, w *writeRun) {
	t.Helper()
	pool, err := w.db.DB()
	if err != nil {
		t.Fatalf("the case's pool: %v", err)
	}
	conn, err := pool.Conn(context.Background())
	if err != nil {
		t.Fatalf("a connection to hold the audit lock: %v", err)
	}
	tx, err := conn.BeginTx(context.Background(), &sql.TxOptions{})
	if err != nil {
		t.Fatalf("beginning the lock transaction: %v", err)
	}
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE audit_logs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("locking audit_logs: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(); _ = conn.Close() })
}

// ownerSession signs a throwaway user in, makes it an owner of the seeded organization, and returns
// its session, as the organization verify write case does.
func ownerSession(t *testing.T, w *writeRun) identitySession {
	t.Helper()
	sess := w.signIn(w.newUser(true))
	orgID := identityJoinOrganization(t, w, sess)
	account, _ := w.sendJSON(identityJSON(t, sess, http.MethodGet, "/api/v2/account/details", nil))
	userID := dataID(t, account)
	err := w.db.Exec(`INSERT INTO team_members (id, team_id, user_id, created_at)
		SELECT uuid_generate_v4(), id, ?, now() FROM teams WHERE organization_id = ? AND name = 'owners'`,
		userID, orgID).Error
	if err != nil {
		t.Fatalf("add the signed-in user to the owners team: %v", err)
	}
	return sess
}

const verificationTimeoutSummary = "The verification did not finish within its time budget."

func init() {
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/admin/audit-events/actions/verify", name: "verification-timeout",
			summary: verificationTimeoutSummary, status: http.StatusServiceUnavailable,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				holdAuditLogs(t, w)
				return w.jsonRequest(t, http.MethodPost, "/api/v2/admin/audit-events/actions/verify", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/organizations/:name/audit-events/actions/verify", name: "verification-timeout",
			summary: verificationTimeoutSummary, status: http.StatusServiceUnavailable,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				sess := ownerSession(t, w)
				holdAuditLogs(t, w)
				return identityJSON(t, sess, http.MethodPost, "/api/v2/organizations/"+w.org()+"/audit-events/actions/verify", nil)
			},
		},
		errorCase{
			route: "POST /api/v2/runner/cache/promotions/:id/drop", name: "audit-write-failed",
			summary: "The refusal could not be recorded, so the promotion was left unchanged.", status: http.StatusServiceUnavailable,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				r := infraRegisterRunner(t, w)
				pool := uuid.MustParse(r.poolID)
				var owner models.AgentPool
				if err := w.db.Select("id", "organization_id").First(&owner, "id = ?", pool).Error; err != nil {
					t.Fatalf("loading the runner's pool: %v", err)
				}
				p := &models.CachePromotion{
					OrganizationID: owner.OrganizationID, AgentPoolID: &pool, RunnerID: uuid.MustParse(r.id),
					JobKind: string(models.JobTypeTofuRun), JobID: "run-goldenerrorcache",
					Entry:  models.JSONB{"kind": "provider", "name": "registry.opentofu.org/hashicorp/null", "version": "3.2.4", "platform": "linux_amd64"},
					Status: models.CachePromotionPending,
				}
				if err := w.db.Create(p).Error; err != nil {
					t.Fatalf("creating the promotion: %v", err)
				}
				// The refusal's audit insert fails in this copy, so the drop fails closed.
				if err := w.db.Exec(`ALTER TABLE audit_logs ADD CONSTRAINT golden_refuse_refusals CHECK (action <> 'cache.poisoning_refused') NOT VALID`).Error; err != nil {
					t.Fatalf("making the refusal's audit write fail: %v", err)
				}
				return infraRunnerRequest(t, w, r.token, "/api/v2/runner/cache/promotions/"+p.ID.String()+"/drop",
					map[string]any{"reason": "the package hashes to a digest the lock file does not pin", "poisoned": true})
			},
		},
	)
}
