// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// holdOrganizationDelete starts the delete of org, which takes its locks and goes no further, and returns what
// rolls it back.
func holdOrganizationDelete(t *testing.T, db *gorm.DB, org uuid.UUID) (rollBack func()) {
	t.Helper()
	hold := db.Begin()
	t.Cleanup(func() { hold.Rollback() })
	if err := hold.Exec("SELECT 1 FROM organizations WHERE id = ? FOR KEY SHARE", org).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	removed, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		_, err := repository.NewOrganizationRepository(db).WithContext(ctx).Remove(org)
		removed <- err
	}()
	dbtest.WaitUntilBlocked(t, db, dbtest.BackendPID(t, hold), done)
	return func() {
		cancel()
		if err := <-removed; err == nil {
			t.Error("the canceled delete removed the organization")
		}
		hold.Rollback()
	}
}

// A sync requested while the inventory's organization is being deleted answers 409 when that outlasts the
// request's wait, and leaves the last sync as it was: the delete can still fail (#1497).
func TestInventorySyncEntry_WhileTheOrganizationIsDeleted(t *testing.T) {
	f := setupSyncEntry(t)
	file := f.inventory(t, f.gitlab.ID, &f.onOpen.ID)
	constructed := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "syncentry-" + uuid.NewString()[:8],
		Type: models.InventoryTypeConstructed, LastSyncStatus: "completed",
	}
	playbook := &models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: f.projectID, Name: "syncentry-" + uuid.NewString()[:8], PlaybookPath: "site.yml",
		VCSConnectionID: &f.gitlab.ID, VCSRepository: "acme/playbooks", VCSBranch: "main", LastSyncStatus: "successful",
	}
	for _, row := range []any{constructed, playbook} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID) })
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgID).Update("allow_stored_vcs_credentials_on_agent_pools", true).Error; err != nil {
		t.Fatal(err)
	}
	playbooks := &PlaybookHandler{
		playbookRepo: repository.NewAnsiblePlaybookRepository(f.db), workItems: f.items, authService: auth.NewService(repository.NewUserRepository(f.db)),
		rbacService: rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	}
	f.router.POST("/api/v2/ansible/playbooks/:id/actions/sync", playbooks.SyncPlaybook)
	rollBack := holdOrganizationDelete(t, f.db, f.orgID)
	for name, id := range map[string]uuid.UUID{"file sync": file.ID, "rebuild": constructed.ID} {
		if code, body := f.sync(t, id); code != http.StatusConflict {
			t.Errorf("%s: %d %s, want 409", name, code, body)
		}
		if status, syncErr, items := f.state(t, id); status != "completed" || syncErr != "" || items != 0 {
			t.Errorf("%s: status %q, error %q, %d work items, want nothing written", name, status, syncErr, items)
		}
	}
	if code, body := f.call(t, http.MethodPost, "/api/v2/ansible/playbooks/"+playbook.ID.String()+"/actions/sync", ""); code != http.StatusConflict {
		t.Errorf("playbook sync: %d %s, want 409", code, body)
	}
	var stored models.AnsiblePlaybook
	if err := f.db.First(&stored, "id = ?", playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.LastSyncStatus != "successful" || stored.LastSyncError != "" {
		t.Errorf("the playbook's last sync is %q (%q), want it to stay successful", stored.LastSyncStatus, stored.LastSyncError)
	}
	rollBack()
	if code, body := f.sync(t, file.ID); code != http.StatusAccepted {
		t.Errorf("a sync after the delete was rolled back: %d %s, want 202", code, body)
	}
}

// A refused sync leaves the status alone that another request wrote while it waited: a capture that ended
// meanwhile stays ended (#1497).
func TestSyncPlaybook_ARefusalRestoresNoStatus(t *testing.T) {
	f := setupSyncEntry(t)
	playbook := &models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: f.projectID, Name: "syncentry-" + uuid.NewString()[:8], PlaybookPath: "site.yml",
		VCSConnectionID: &f.gitlab.ID, VCSRepository: "acme/playbooks", VCSBranch: "main", LastSyncStatus: "syncing",
	}
	if err := f.db.Create(playbook).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID) })
	repo := repository.NewAnsiblePlaybookRepository(f.db)
	playbooks := &PlaybookHandler{
		playbookRepo: repo, workItems: f.items, authService: auth.NewService(repository.NewUserRepository(f.db)),
		rbacService: rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	}
	f.router.POST("/api/v2/ansible/playbooks/:id/actions/sync", playbooks.SyncPlaybook)
	// The capture that was running ends after the handler read the playbook, before the request locks it.
	var once sync.Once
	dbtest.OnStatement(t, f.db, `FROM "ansible_playbooks"`, func(*gorm.DB) {
		once.Do(func() {
			if err := repo.UpdateSyncStatus(playbook.ID, "successful", ""); err != nil {
				t.Errorf("ending the capture: %v", err)
			}
		})
	})
	rollBack := holdOrganizationDelete(t, f.db, f.orgID)
	defer rollBack()
	if code, body := f.call(t, http.MethodPost, "/api/v2/ansible/playbooks/"+playbook.ID.String()+"/actions/sync", ""); code != http.StatusConflict {
		t.Errorf("the sync answered %d %s, want 409", code, body)
	}
	stored, err := repo.GetByID(playbook.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastSyncStatus != "successful" {
		t.Errorf("the playbook's last sync is %q, want the successful one that ended meanwhile", stored.LastSyncStatus)
	}
}

// Run now while the organization is being deleted answers 409 and records no run.
func TestRunNow_WhileTheOrganizationIsDeleted(t *testing.T) {
	f := setupErrorEnvelope(t)
	schedule := func() models.AnsibleSchedule {
		t.Helper()
		var row models.AnsibleSchedule
		if err := f.db.First(&row, "id = ?", f.enabledSourceSchedule).Error; err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := schedule()
	rollBack := holdOrganizationDelete(t, f.db, f.orgID)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/ansible/schedules/"+f.enabledSourceSchedule+"/actions/run-now", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Errorf("Run now answered %d %s, want 409", rec.Code, rec.Body.String())
	}
	if after := schedule(); after.LastRunStatus != before.LastRunStatus || after.LastRunAt != nil || after.LastWorkItemID != before.LastWorkItemID {
		t.Errorf("Run now recorded the run %q at %v, want none", after.LastRunStatus, after.LastRunAt)
	}
	rollBack()
}

// A launch refused for what its capture belongs to answers as a sync does, and names what is gone.
func TestLaunchAccepted_ParentDeleted(t *testing.T) {
	for _, tc := range []struct {
		err    error
		code   int
		detail string
	}{
		{repository.ErrWorkItemParentDeleting, http.StatusConflict, "The project or organization is being deleted"},
		{repository.ErrWorkItemParentGone, http.StatusNotFound, "deleted"},
		{&repository.WorkItemGoneError{Resource: "playbook"}, http.StatusNotFound, "The playbook was deleted"},
		{&repository.WorkItemGoneError{Resource: "inventory source"}, http.StatusNotFound, "The inventory source was deleted"},
		{&repository.WorkItemGoneError{Resource: "organization"}, http.StatusNotFound, "The organization was deleted"},
	} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		if launchAccepted(c, fmt.Errorf("requesting the job's playbook capture: %w", tc.err), "Failed to launch job") {
			t.Errorf("%v was accepted", tc.err)
		}
		if body := rec.Body.String(); rec.Code != tc.code || !strings.Contains(body, tc.detail) || strings.Contains(body, "capture") {
			t.Errorf("%v answered %d %s, want %d with %q", tc.err, rec.Code, body, tc.code, tc.detail)
		}
	}
}
