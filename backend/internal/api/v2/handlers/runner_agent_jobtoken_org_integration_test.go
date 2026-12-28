// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the credential handout boundary (#1262, AC-01): a job token is issued only by a
// transaction ordered against the deletion of the job's organization.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Each test deletes only the
// organization its own fixture created. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestJobTokenOrganization

//go:build integration

package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// TestJobTokenOrganization_DeletionFirstRefuses holds the organization row the way a deletion does,
// starts a token request, then commits the deletion: the request waits on the organization row and
// answers the coded job-deleted refusal, and no key is issued.
func TestJobTokenOrganization_DeletionFirstRefuses(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.jobTokenRouter()
	job := f.seedJob(t, nil, f.runnerA1)

	deleting := f.db.Begin()
	if err := deleting.Error; err != nil {
		t.Fatal(err)
	}
	var org models.Organization
	if err := deleting.Clauses(clause.Locking{Strength: "UPDATE"}).First(&org, "id = ?", f.orgA).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/token", nil)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		deleting.Rollback()
		t.Fatalf("the token request finished with %d while the organization row was held; it must wait on it", code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := deleting.Model(&org).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	if err := deleting.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != http.StatusNotFound {
		t.Fatalf("token request after the deletion committed: status %d, want 404 job-deleted", code)
	}
	var keys int64
	f.db.Model(&models.APIKey{}).Where("organization_id = ? AND kind = ?", f.orgA, models.APIKeyKindJob).Count(&keys)
	if keys != 0 {
		t.Errorf("%d job keys exist for the deleted organization, want 0", keys)
	}
}

// TestJobTokenOrganization_TokenFirstIsExpiredByDeletion issues a token, then deletes the
// organization: the deletion is ordered after the token and expires it.
func TestJobTokenOrganization_TokenFirstIsExpiredByDeletion(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouter()
	job := f.seedJob(t, nil, f.runnerA1)

	code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job")
	if code != http.StatusOK {
		t.Fatalf("minting before the deletion: status %d, want 200", code)
	}
	if err := repository.NewOrganizationRepository(f.db).Delete(f.orgA); err != nil {
		t.Fatalf("deleting the organization: %v", err)
	}
	var key models.APIKey
	err := f.db.First(&key, "id = ?", f.keys["job"].ID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return // removed with the organization: no longer usable either
	}
	if err != nil {
		t.Fatalf("reading the issued key: %v", err)
	}
	if key.ExpiresAt == nil || key.ExpiresAt.After(time.Now()) {
		t.Errorf("the key issued before the deletion expires at %v, want expired by the deletion", key.ExpiresAt)
	}
}

// assertTokenWaitsOnDeletion holds the organization row as a deletion does, requests a token for jobID
// as the launcher behind key, then commits the deletion: the request waits on the row and gets 404.
func assertTokenWaitsOnDeletion(t *testing.T, db *gorm.DB, r http.Handler, org uuid.UUID, key, jobID string) {
	t.Helper()
	deleting := db.Begin()
	var locked models.Organization
	if err := deleting.Clauses(clause.Locking{Strength: "UPDATE"}).First(&locked, "id = ?", org).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+jobID+"/token", nil)
		req.Header.Set("X-Test-Key", key)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		deleting.Rollback()
		t.Fatalf("the token request for %s finished with %d while the organization row was held", jobID, code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := deleting.Model(&locked).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	if err := deleting.Commit().Error; err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != http.StatusNotFound {
		t.Fatalf("token request for %s after the deletion committed: status %d, want 404 job-deleted", jobID, code)
	}
}

// TestJobTokenOrganization_RunWaitsOnDeletion covers an OpenTofu run.
func TestJobTokenOrganization_RunWaitsOnDeletion(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.jobTokenRouter()
	run := f.seedClaimedPlan(t)
	assertTokenWaitsOnDeletion(t, f.db, r, f.orgA, "a1", run.ID)
}

// TestJobTokenOrganization_WorkItemWaitsOnDeletion covers a work item: a file sync claimed by a1.
func TestJobTokenOrganization_WorkItemWaitsOnDeletion(t *testing.T) {
	f := setupWorkItemRunner(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	if err := f.db.Model(inv).Updates(map[string]any{"vcs_connection_id": f.vcsConn, "identity_binding_id": b.ID}).Error; err != nil {
		t.Fatal(err)
	}
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
		t.Fatalf("claiming %s: %d %s", item.ID, rec.Code, rec.Body.String())
	}
	assertTokenWaitsOnDeletion(t, f.db, f.r, f.orgA, "a1", item.ID)
}
