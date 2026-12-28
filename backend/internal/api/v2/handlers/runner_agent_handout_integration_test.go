// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Integration tests for the credential handout boundary (#1262, AC-02 and AC-04): an artifact response
// is sent only after a final authorization ordered against organization deletion, and a job token that
// stops authorizing the attempt while the response is prepared releases nothing.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Each test deletes only the
// organization its own fixture created. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestHandout

//go:build integration

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm/clause"
)

// TestHandout_FileSyncOrganizationDeletedDuringTokenFetch deletes the organization while the provider
// answers the clone token request: the artifact response is the job-deleted refusal and carries no
// clone inputs.
func TestHandout_FileSyncOrganizationDeletedDuringTokenFetch(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	_, item := f.syncOnPoolA(t, conn.ID, "fs-org-deleted")
	g.mu.Lock()
	g.beforeAnswer = func() {
		if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
			t.Errorf("deleting the organization: %v", err)
		}
	}
	g.mu.Unlock()

	rec, art := f.artifacts(t, "fs-org-deleted", item.ID)
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobDeleted || art.Clone != nil {
		t.Fatalf("artifacts after the organization was deleted = %d %s, want 404 %s and no clone inputs", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobDeleted)
	}
	if strings.Contains(rec.Body.String(), "ghs_") {
		t.Errorf("the refusal carries a token: %s", rec.Body.String())
	}
}

// TestHandout_FileSyncTokenExpiredDuringPreparation expires the presenting job token while the provider
// answers: the response is the token-revoked refusal with no clone inputs.
func TestHandout_FileSyncTokenExpiredDuringPreparation(t *testing.T) {
	f := setupWorkItemRunner(t)
	g, conn := f.githubApp(t)
	_, item := f.syncOnPoolA(t, conn.ID, "fs-expired")
	key := f.keys["fs-expired"]
	g.mu.Lock()
	g.beforeAnswer = func() {
		if err := f.db.Model(&models.APIKey{}).Where("id = ?", key.ID).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
			t.Errorf("expiring the job token: %v", err)
		}
	}
	g.mu.Unlock()

	rec, art := f.artifacts(t, "fs-expired", item.ID)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTokenRevoked || art.Clone != nil {
		t.Fatalf("artifacts after the token expired = %d %s, want 403 %s and no clone inputs", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobTokenRevoked)
	}
}

// TestHandout_AnsibleWaitsOnTheOrganizationRow holds the organization row the way a deletion does: the
// Ansible artifact request prepares its response, waits on that row in its final authorization, and
// answers the job-deleted refusal once the deletion commits.
func TestHandout_AnsibleWaitsOnTheOrganizationRow(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouter()
	job := f.seedJob(t, nil, f.runnerA1)
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("minting the job token: %d", code)
	}

	deleting := f.db.Begin()
	var org models.Organization
	if err := deleting.Clauses(clause.Locking{Strength: "UPDATE"}).First(&org, "id = ?", f.orgA).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	}()
	select {
	case rec := <-done:
		deleting.Rollback()
		t.Fatalf("the artifact request answered %d while the organization row was held; it must wait on it", rec.Code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := deleting.Model(&org).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	if err := deleting.Commit().Error; err != nil {
		t.Fatal(err)
	}
	rec := <-done
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobDeleted {
		t.Fatalf("artifacts after the deletion committed = %d %s, want 404 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobDeleted)
	}
}

// TestHandout_StoredCredentialSettingTurnedOffBeforeTheHandoutCommits turns the stored-credential
// setting off in a transaction that holds the organization row while the artifact request, which read
// the setting on, reaches its final authorization: once the switch-off commits, the request settles the
// work item with the refusal and answers the coded terminal 403 without the stored credential.
func TestHandout_StoredCredentialSettingTurnedOffBeforeTheHandoutCommits(t *testing.T) {
	f := setupWorkItemRunner(t)
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", true).Error; err != nil {
		t.Fatal(err)
	}
	_, item := f.syncOnPoolA(t, f.vcsConn, "fs-switch-off")

	switching := f.db.Begin()
	var org models.Organization
	if err := switching.Clauses(clause.Locking{Strength: "UPDATE"}).First(&org, "id = ?", f.orgA).Error; err != nil {
		switching.Rollback()
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- runnerDo(t, f.r, "fs-switch-off", http.MethodGet, "/api/v2/runner/jobs/"+item.ID+"/artifacts", nil)
	}()
	select {
	case rec := <-done:
		switching.Rollback()
		t.Fatalf("the artifact request answered %d while the organization row was held; it must wait on it", rec.Code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := switching.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
		switching.Rollback()
		t.Fatal(err)
	}
	if err := switching.Commit().Error; err != nil {
		t.Fatal(err)
	}
	rec := <-done
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal || strings.Contains(rec.Body.String(), "glpat-") {
		t.Fatalf("artifacts after the switch-off committed = %d %s, want the coded terminal 403 without the stored credential", rec.Code, rec.Body.String())
	}
	var settled models.WorkItem
	if err := f.db.First(&settled, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if settled.Status != models.WorkItemStatusFailed || !strings.Contains(settled.ErrorMessage, "Allow stored VCS credentials on agent pools") {
		t.Errorf("work item after the refusal = %s %q, want failed with the stored-credential refusal", settled.Status, settled.ErrorMessage)
	}
	var live int64
	f.db.Model(&models.APIKey{}).Where("id = ? AND (expires_at IS NULL OR expires_at > ?)", f.keys["fs-switch-off"].ID, time.Now()).Count(&live)
	if live != 0 {
		t.Errorf("the attempt's job token is still live after the settled refusal")
	}
}

// TestHandout_OpenTofuWaitsOnTheOrganizationRow holds the organization row as a deletion does: an
// OpenTofu run's artifact request waits on it in its final authorization and answers job-deleted once
// the deletion commits.
func TestHandout_OpenTofuWaitsOnTheOrganizationRow(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouter()
	run := f.seedClaimedPlan(t)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "run-job"); code != http.StatusOK {
		t.Fatalf("minting the run's job token: %d", code)
	}
	deleting := f.db.Begin()
	var org models.Organization
	if err := deleting.Clauses(clause.Locking{Strength: "UPDATE"}).First(&org, "id = ?", f.orgA).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- runnerDo(t, r, "run-job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/artifacts", nil)
	}()
	select {
	case rec := <-done:
		deleting.Rollback()
		t.Fatalf("the run's artifact request answered %d while the organization row was held; it must wait on it", rec.Code)
	case <-time.After(500 * time.Millisecond):
	}
	if err := deleting.Model(&org).UpdateColumn("deleted_at", time.Now()).Error; err != nil {
		deleting.Rollback()
		t.Fatal(err)
	}
	if err := deleting.Commit().Error; err != nil {
		t.Fatal(err)
	}
	rec := <-done
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobDeleted {
		t.Fatalf("run artifacts after the deletion committed = %d %s, want 404 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobDeleted)
	}
}

// TestHandout_GitHubTokenConnectionSettingOffSettlesTargetAndHistory uses a GitHub personal access
// token connection, a stored credential: with the setting off when the handout is authorized, the work
// item, the inventory's status and the sync's history row all record the refusal, and no credential
// leaves.
func TestHandout_GitHubTokenConnectionSettingOffSettlesTargetAndHistory(t *testing.T) {
	f := setupWorkItemRunner(t)
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, AccessToken: "ghp_stored_" + uuid.NewString()[:8], AccountName: "acme-" + uuid.NewString()[:6]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}) })
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", true).Error; err != nil {
		t.Fatal(err)
	}
	inv, item := f.syncOnPoolA(t, conn.ID, "fs-pat")
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("allow_stored_vcs_credentials_on_agent_pools", false).Error; err != nil {
		t.Fatal(err)
	}
	rec, art := f.artifacts(t, "fs-pat", item.ID)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobTerminal || art.Clone != nil || strings.Contains(rec.Body.String(), conn.AccessToken) {
		t.Fatalf("artifacts for a GitHub token connection with the setting off = %d %s, want the coded terminal 403 without the token", rec.Code, rec.Body.String())
	}
	var settled models.WorkItem
	if err := f.db.First(&settled, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if settled.Status != models.WorkItemStatusFailed {
		t.Errorf("work item status = %s, want failed", settled.Status)
	}
	var target models.AnsibleInventory
	if err := f.db.First(&target, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if target.LastSyncStatus != "failed" || !strings.Contains(target.LastSyncError, "Allow stored VCS credentials on agent pools") {
		t.Errorf("inventory status = %q %q, want failed with the stored-credential refusal", target.LastSyncStatus, target.LastSyncError)
	}
	if settled.SyncRunID != nil {
		var history models.AnsibleInventorySync
		if err := f.db.First(&history, "id = ?", *settled.SyncRunID).Error; err != nil {
			t.Fatal(err)
		}
		if history.Status != models.InventorySyncStatusFailed {
			t.Errorf("history row status = %s, want failed", history.Status)
		}
	} else {
		t.Error("the claimed sync has no history row to settle")
	}
}

// TestHandout_StaleRequestLeavesTheNewReservation re-queues a claimed file sync and reserves it again
// for the same launcher, as lost-launcher recovery and the next offer do: the old attempt's artifact
// request gets the coded terminal refusal and no credential, and the new reservation stays.
func TestHandout_StaleRequestLeavesTheNewReservation(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, item := f.syncOnPoolA(t, f.vcsConn, "fs-stale")
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).
		Updates(map[string]any{"status": models.WorkItemStatusPending, "started_at": nil, "sync_run_id": nil}).Error; err != nil {
		t.Fatal(err)
	}
	rec, art := f.artifacts(t, "fs-stale", item.ID)
	if rec.Code != http.StatusForbidden || art.Clone != nil {
		t.Fatalf("artifacts for a re-queued attempt = %d %s, want the coded refusal and no clone inputs", rec.Code, rec.Body.String())
	}
	var after models.WorkItem
	if err := f.db.First(&after, "id = ?", item.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.Status != models.WorkItemStatusPending || after.RunnerID == nil {
		t.Errorf("after the stale request the work item is %s with runner %v, want still pending and reserved", after.Status, after.RunnerID)
	}
}
