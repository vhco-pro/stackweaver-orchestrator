// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"encoding/binary"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The answers to requests that waited too long behind others for the same record (#1281): 429 for a
// report of an Ansible job, 503 for a delete. Each case waits for the real limit, 8 or 10 seconds.

// holdInDatabase runs a locking statement in a transaction that stays open until the case ends.
func holdInDatabase(t *testing.T, w *writeRun, statement string, arg any) {
	t.Helper()
	tx := w.db.Begin()
	if tx.Error != nil {
		t.Fatalf("beginning the lock transaction: %v", tx.Error)
	}
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec(statement, arg).Error; err != nil {
		t.Fatalf("taking the lock: %v", err)
	}
}

// startedAnsibleJob launches the seeded template on the runner's pool and claims its job.
func startedAnsibleJob(t *testing.T, w *writeRun, r infraRunner) string {
	t.Helper()
	w.mustSend(t, w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/job-templates/:id"),
		related(document("ansible-job-templates", nil), "agent-pool", "agent-pools", r.poolID)))
	jobID := dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/launch"), nil)))
	// No orchestrator runs here to release the job from its snapshot gate.
	if err := w.db.Model(&models.AnsibleJob{}).Where("id = ?", jobID).Update("queued_at", time.Now()).Error; err != nil {
		t.Fatalf("queueing the job: %v", err)
	}
	w.mustSend(t, infraRunnerRequest(t, w, r.token, "/api/v2/runner/jobs/"+jobID+"/start", map[string]any{"runner_id": r.id}))
	return jobID
}

// reportBehindHeldCounter prepares a report of a job whose event counter another session holds.
func reportBehindHeldCounter(route string, body func(r infraRunner) map[string]any) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		r := infraRegisterRunner(t, w)
		jobID := startedAnsibleJob(t, w, r)
		id := uuid.MustParse(jobID)
		// The key createEvent in core/repository locks.
		holdInDatabase(t, w, "SELECT pg_advisory_xact_lock(?)", int64(binary.BigEndian.Uint64(id[:8])>>1)) //nolint:gosec // the shift keeps it in range
		return infraRunnerRequest(t, w, r.token, "/api/v2/runner/jobs/"+jobID+"/"+route, body(r))
	}
}

// deleteBehindAnother starts a delete that blocks on a row another session holds, and returns a
// second one for the same record.
func deleteBehindAnother(t *testing.T, w *writeRun, lock, target, id string) *http.Request {
	t.Helper()
	var first sync.WaitGroup
	t.Cleanup(first.Wait) // after the lock is released: cleanups run last in, first out
	holdInDatabase(t, w, lock, id)
	req := w.jsonRequest(t, http.MethodDelete, target+id, nil)
	first.Go(func() { w.send(req) })

	const blocked = `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var n int
		if err := w.db.Raw(blocked).Scan(&n).Error; err != nil {
			t.Fatalf("looking for the blocked delete: %v", err)
		}
		if n > 0 {
			return w.jsonRequest(t, http.MethodDelete, target+id, nil)
		}
		if time.Now().After(deadline) {
			t.Fatal("the first delete never waited for the held row")
		}
	}
}

const (
	reportsBusySummary = "The job's earlier reports were not stored within 8 seconds. Nothing of this report is stored."
	deleteBusySummary  = "Earlier deletes of the same record did not finish within 10 seconds. The record is unchanged by this request."
)

func init() {
	registerErrorCases(
		errorCase{
			route: "POST /api/v2/runner/jobs/:id/output", name: "reports-busy",
			summary: reportsBusySummary, status: http.StatusTooManyRequests,
			prepare: reportBehindHeldCounter("output", func(r infraRunner) map[string]any {
				return map[string]any{"runner_id": r.id, "stream": "stdout", "output": "PLAY [all] ****\n"}
			}),
		},
		errorCase{
			route: "POST /api/v2/runner/jobs/:id/events", name: "reports-busy",
			summary: reportsBusySummary, status: http.StatusTooManyRequests,
			prepare: reportBehindHeldCounter("events", func(infraRunner) map[string]any {
				return map[string]any{"event": "galaxy_install", "task": "Install collections from requirements.yml", "stdout": "", "stderr": "", "failed": false}
			}),
		},
		errorCase{
			route: "DELETE /api/v2/ansible/inventories/:id", name: "deletes-busy",
			summary: deleteBusySummary, status: http.StatusServiceUnavailable,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/inventories"),
					document("ansible-inventories", map[string]any{"name": "golden-write-doomed"}))
				return deleteBehindAnother(t, w, "SELECT 1 FROM ansible_inventories WHERE id = ? FOR UPDATE", "/api/v2/ansible/inventories/", id)
			},
		},
		errorCase{
			route: "DELETE /api/v2/vcs-connections/:id", name: "removals-busy",
			summary: deleteBusySummary, status: http.StatusServiceUnavailable,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return deleteBehindAnother(t, w, "SELECT 1 FROM vcs_connections WHERE id = ? FOR UPDATE", "/api/v2/vcs-connections/", infraCreateVCSConnection(t, w))
			},
		},
	)
}
