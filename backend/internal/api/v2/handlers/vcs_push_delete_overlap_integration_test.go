// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A push beside the delete of the organization that it reaches (#1497): nothing is lost when that delete is
// rolled back, and when it takes longer than the sync waits, the push says what was not queued.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// rolledBackOnTry ends the delete once a creation was refused its lock, which is how a test knows that the two
// overlap. Call it before the delete begins.
func rolledBackOnTry(t *testing.T, db *gorm.DB) (watch func(rollBack func())) {
	t.Helper()
	tried := make(chan struct{})
	var once sync.Once
	dbtest.OnStatement(t, db, "pg_try_advisory_xact_lock_shared", func(*gorm.DB) { once.Do(func() { close(tried) }) })
	return func(rollBack func()) {
		go func() {
			select {
			case <-tried:
				rollBack()
			case <-t.Context().Done():
			}
		}()
	}
}

// deletingOrganization starts the delete of org, which takes its locks and goes no further. rollBack ends it.
func deletingOrganization(t *testing.T, db *gorm.DB, org uuid.UUID) (rollBack func()) {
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

func TestPush_BesideTheDeleteOfItsOrganization(t *testing.T) {
	for name, outlasts := range map[string]bool{"rolled back in time": false, "takes longer": true} {
		t.Run(name, func(t *testing.T) {
			f := setupInstallationWebhook(t)
			q := pushHandler(f)
			org, installation := f.organization(t), f.installation(t)
			conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, InstallationID: strconv.FormatInt(installation, 10), AccountName: "acme"}
			playbook, inventory := ansibleOnlyRepo(t, f, q, org, conn, "acme/deleting-"+uuid.NewString()[:8])
			onTry := rolledBackOnTry(t, f.db)
			rollBack := deletingOrganization(t, f.db, org.ID)
			if !outlasts {
				onTry(rollBack)
			}
			item, err := f.handler.requestPlaybookSync(playbook)
			counted := f.handler.requestInventorySync(inventory)
			if outlasts {
				rollBack()
			}

			var pb models.AnsiblePlaybook
			var inv models.AnsibleInventory
			if err := f.db.First(&pb, "id = ?", playbook.ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := f.db.First(&inv, "id = ?", inventory.ID).Error; err != nil {
				t.Fatal(err)
			}
			if !counted {
				t.Error("the delivery does not count the inventory")
			}
			if !outlasts {
				if err != nil || item == nil || q.count() != 2 {
					t.Errorf("the push queued %d syncs and the playbook's returned %v, want both queued", q.count(), err)
				}
				return
			}
			if err == nil || q.count() != 0 {
				t.Errorf("the push queued %d syncs, want none", q.count())
			}
			if pb.LastSyncStatus != "failed" || pb.LastSyncError != coreansible.PushedPlaybookDeletingReason {
				t.Errorf("the playbook's last sync is %q: %q, want it to say what the push did not start", pb.LastSyncStatus, pb.LastSyncError)
			}
			if inv.LastSyncStatus != "failed" || inv.LastSyncError != coreansible.PushedInventoryDeletingReason {
				t.Errorf("the inventory's last sync is %q: %q, want it to say what the push did not start", inv.LastSyncStatus, inv.LastSyncError)
			}
		})
	}
}

func TestTagPush_BesideTheDeleteOfItsOrganization(t *testing.T) {
	for name, outlasts := range map[string]bool{"rolled back in time": false, "takes longer": true} {
		t.Run(name, func(t *testing.T) {
			f := setupCapture(t)
			f.tagPublishing()
			module := seedTagModule(t, f.installationWebhookFixture, f.org.ID, &f.connA.ID, f.repo)
			otherOrg := f.organization(t)
			otherConn := &models.VCSConnection{
				ID: uuid.New(), OrganizationID: otherOrg.ID, Provider: models.VCSProviderGitHub,
				InstallationID: f.connA.InstallationID, AccountName: f.connA.AccountName,
			}
			if err := f.db.Create(otherConn).Error; err != nil {
				t.Fatal(err)
			}
			otherModule := seedTagModule(t, f.installationWebhookFixture, otherOrg.ID, &otherConn.ID, f.repo)
			onTry := rolledBackOnTry(t, f.db)
			rollBack := deletingOrganization(t, f.db, f.org.ID)
			if !outlasts {
				onTry(rollBack)
			}
			payload, _ := json.Marshal(map[string]any{
				"ref": "refs/tags/v3.0.0", "ref_type": "tag",
				"repository":   map[string]any{"full_name": f.repo, "id": 1},
				"installation": map[string]any{"id": f.instA},
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/vcs-connections/github/webhook", bytes.NewReader(payload))
			c.Request.Header.Set("X-GitHub-Event", "push")
			c.Request.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
			f.handler.HandleInstallationWebhook(c)
			c.Writer.WriteHeaderNow()
			body, queued := w.Body.String(), len(captures(t, f.installationWebhookFixture, module))
			if got := len(captures(t, f.installationWebhookFixture, otherModule)); got != 1 {
				t.Errorf("the push queued %d captures in the other organization, want one", got)
			}
			if outlasts {
				rollBack()
				if w.Code != http.StatusInternalServerError || queued != 0 || !strings.Contains(body, "1 not queued") || !strings.Contains(body, module.Name) {
					t.Errorf("the push queued %d captures and answered %d %s, want HTTP 500 naming the module that got none", queued, w.Code, body)
				}
				return
			}
			if w.Code != http.StatusOK || queued != 1 || strings.Contains(body, "not queued") {
				t.Errorf("the push queued %d captures and answered %d %s, want one and HTTP 200", queued, w.Code, body)
			}
		})
	}
}
