// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A file sync's artifacts request hands out clone inputs only while the claim it was authorized for
// still holds the work item when the response is written: not after the sync was requeued, claimed
// again, canceled during the last read before the response, or left without its VCS connection.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestFileSyncHandout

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
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// wantNoHandout asserts the artifacts response is the coded terminal refusal (403 job-terminal),
// carrying no clone inputs and no credential.
func wantNoHandout(t *testing.T, code int, body string) {
	t.Helper()
	errorCode, _ := runnercontract.DecodeError([]byte(body))
	var handout struct{ Clone json.RawMessage }
	if err := json.Unmarshal([]byte(body), &handout); err != nil {
		t.Errorf("artifacts = %d %s, not JSON: %v", code, body, err)
	}
	if code != http.StatusForbidden || errorCode != runnercontract.ErrorCodeJobTerminal || handout.Clone != nil || strings.Contains(body, "ghs_narrowed") {
		t.Errorf("artifacts = %d %s, want the coded terminal 403 with no clone inputs and no credential", code, body)
	}
}

func TestFileSyncHandout_RequeuedOrReclaimedDuringTheTokenFetch(t *testing.T) {
	for _, reclaimed := range []bool{false, true} {
		name := "requeued"
		if reclaimed {
			name = "claimed again by the same launcher on a later attempt"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			g, conn := f.githubApp(t)
			_, item := f.syncOnPoolA(t, conn.ID, "handout-old")
			g.beforeAnswer = func() {
				g.beforeAnswer = nil
				// What the lost-launcher monitor does to a sync whose launcher went offline.
				if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE work_items SET status = ?, runner_id = NULL, started_at = NULL, sync_run_id = NULL WHERE id = ?", models.WorkItemStatusPending, item.ID).Error; err != nil {
					t.Error(err)
				}
				if reclaimed {
					// The same launcher claims it again: only the attempt tells the claims apart.
					if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
						t.Errorf("claiming again: %d %s", rec.Code, rec.Body.String())
					}
				}
			}
			rec, _ := f.artifacts(t, "handout-old", item.ID)
			if reclaimed {
				if got := f.reload(t, item.ID); got.RunnerID == nil || *got.RunnerID != f.runnerA1.ID || got.Status != models.WorkItemStatusRunning {
					t.Fatalf("after the second claim the work item is %s held by %v, want running on the same launcher", got.Status, got.RunnerID)
				}
			}
			if len(g.requests()) != 1 {
				t.Fatalf("GitHub received %d token requests, want the one the requeue interrupted", len(g.requests()))
			}
			wantNoHandout(t, rec.Code, rec.Body.String())
		})
	}
}

func TestFileSyncHandout_CanceledDuringTheSubscriptionRead(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.azureOIDCRepo = repository.NewAzureOIDCConfigurationRepository(f.db)
	_, conn := f.githubApp(t)
	inv, item := f.syncOnPoolA(t, conn.ID, "handout-sub")
	var started atomic.Bool
	cb := "test:cancel-during-subscription-read-" + uuid.NewString()[:8]
	if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
		if tx.Statement.Table == "azure_o_id_c_configurations" && started.CompareAndSwap(false, true) {
			f.editSource(t, inv.ID, "acme/replaced-"+uuid.NewString()[:6])
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(cb) })
	rec, _ := f.artifacts(t, "handout-sub", item.ID)
	if !started.Load() {
		t.Fatal("the artifacts request never read the organization's Azure subscription")
	}
	wantNoHandout(t, rec.Code, rec.Body.String())
	f.wantCanceledBySourceEdit(t, item.ID)
}

func TestFileSyncHandout_ConnectionRemovedDuringTheTokenFetch(t *testing.T) {
	for _, uninstall := range []bool{false, true} {
		name := "connection deleted through the API"
		if uninstall {
			name = "App uninstalled through the webhook"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			g, conn := f.githubApp(t)
			inv, item := f.syncOnPoolA(t, conn.ID, "handout-conn")
			waiting, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
			if err != nil {
				t.Fatal(err)
			}
			// A connection of the same organization on another installation, which neither removal may touch.
			other := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub, InstallationID: uniqueInstallationID(), AccountName: "acme-" + uuid.NewString()[:6]}
			if err := f.db.Create(other).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
			var remove func() int
			if uninstall {
				remove = f.uninstallThroughTheWebhook(t, conn)
			} else {
				remove = f.removeConnectionThroughTheAPI(t, conn)
			}
			g.beforeAnswer = func() {
				g.beforeAnswer = nil
				if code := remove(); code != http.StatusNoContent && code != http.StatusOK {
					t.Errorf("removing the connection = %d", code)
				}
			}
			rec, _ := f.artifacts(t, "handout-conn", item.ID)
			wantNoHandout(t, rec.Code, rec.Body.String())
			f.wantCanceledBySourceEdit(t, item.ID)
			if waiting.ID != item.ID {
				f.wantCanceledBySourceEdit(t, waiting.ID)
			}
			var gone, kept int64
			f.db.Model(&models.VCSConnection{}).Where("id = ?", conn.ID).Count(&gone)
			f.db.Model(&models.VCSConnection{}).Where("id = ?", other.ID).Count(&kept)
			if gone != 0 || kept != 1 {
				t.Errorf("after the removal: the connection exists %d times, the other installation's %d; want 0 and 1", gone, kept)
			}
		})
	}
}

// removeConnectionThroughTheAPI returns a call of DELETE /api/v2/vcs-connections/:id for conn, made
// by a member of organization A's owners team created for the test.
func (f *workItemRunnerFixture) removeConnectionThroughTheAPI(t *testing.T, conn *models.VCSConnection) func() int {
	t.Helper()
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "handout-owner-" + uuid.NewString(), Email: "handout-owner-" + uuid.NewString()[:8] + "@example.test", Name: "handout owner"}
	if err := f.db.Create(owner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", owner.ID).Delete(&models.User{}) })
	var team models.Team
	if err := f.db.Where("organization_id = ? AND name = ?", f.orgA, "owners").First(&team).Error; err != nil {
		team = models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
		if err := f.db.Create(&team).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", team.ID).Delete(&models.Team{}) })
	}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: owner.ID}
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID}
	for _, row := range []any{member, teamMember} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", teamMember.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", member.ID).Delete(&models.OrganizationMember{})
	})
	orgRepo := repository.NewOrganizationRepository(f.db)
	h := NewVCSConnectionHandlerV2(repository.NewVCSConnectionRepository(f.db), orgRepo, auth.NewService(repository.NewUserRepository(f.db)), nil,
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)))
	router := gin.New()
	router.Use(testUserAuth())
	h.SetGitCredentialRepository(repository.NewGitCredentialRepository(f.db))
	router.DELETE("/api/v2/vcs-connections/:id", h.Delete)
	return func() int {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/api/v2/vcs-connections/"+conn.ID.String(), nil)
		req.Header.Set("X-Test-User", owner.ID.String())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
}

// uninstallThroughTheWebhook returns a call of the GitHub App installation webhook that delivers a
// signed `deleted` event for conn's installation.
func (f *workItemRunnerFixture) uninstallThroughTheWebhook(t *testing.T, conn *models.VCSConnection) func() int {
	t.Helper()
	const secret = "handout-uninstall-secret"
	t.Setenv("GITHUB_WEBHOOK_SECRET", secret)
	manager, err := vcs.NewGitHubAppManager()
	if err != nil {
		t.Fatal(err)
	}
	h := &VCSAppInstallationHandlerV2{
		vcsConnectionRepo: repository.NewVCSConnectionRepository(f.db),
		orgRepo:           repository.NewOrganizationRepository(f.db),
		githubAppManager:  manager,
	}
	installation, err := strconv.ParseInt(conn.InstallationID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"action":       "deleted",
		"installation": map[string]any{"id": installation, "account": map[string]any{"login": conn.AccountName, "type": "Organization"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return func() int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v2/vcs-connections/github/webhook", bytes.NewReader(payload))
		c.Request.Header.Set("X-GitHub-Event", "installation")
		c.Request.Header.Set("X-Hub-Signature-256", githubSign(payload, secret))
		h.HandleInstallationWebhook(c)
		c.Writer.WriteHeaderNow()
		return w.Code
	}
}

// The last check before the response also confirms the source the request read: when the connection
// is removed, or the inventory's source changes, in a way that cancels nothing (the stated overlap
// of a delete with a concurrent attach), a claim that still holds gets no clone inputs and no
// credential (#1113, D2, R-53 F-01; AC-23).
func TestFileSyncHandout_SourceGoneWithoutACancellation(t *testing.T) {
	for _, change := range []string{"connection removed", "source changed"} {
		t.Run(change, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			g, conn := f.githubApp(t)
			inv, item := f.syncOnPoolA(t, conn.ID, "handout-gone")
			g.beforeAnswer = func() {
				g.beforeAnswer = nil
				raw := f.db.Session(&gorm.Session{NewDB: true})
				var err error
				if change == "connection removed" {
					// A direct delete: the foreign key detaches the inventory and nothing cancels the sync.
					err = raw.Exec("DELETE FROM vcs_connections WHERE id = ?", conn.ID).Error
				} else {
					err = raw.Exec("UPDATE ansible_inventories SET vcs_repository = ? WHERE id = ?", "acme/elsewhere-"+uuid.NewString()[:6], inv.ID).Error
				}
				if err != nil {
					t.Error(err)
				}
			}
			rec, _ := f.artifacts(t, "handout-gone", item.ID)
			if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusRunning && got.Status != models.WorkItemStatusFailed {
				t.Fatalf("work item = %s, want the claim still running or failed by the refusal", got.Status)
			}
			wantNoHandout(t, rec.Code, rec.Body.String())
		})
	}
}
