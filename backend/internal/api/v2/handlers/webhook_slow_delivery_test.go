// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// GitHub waits 10 seconds for an answer to a delivery, closes the connection and does not send the
// delivery again. The runs of a slow delivery are queued all the same, and its event names the
// workspaces that got one and those that did not.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// hangUp delivers body and ends the request's context as soon as the delivery has loaded its
// workspaces, before it queues a run.
func (f *captureFixture) hangUp(t *testing.T, provider, event string, body map[string]any) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if event == "pull_request" {
		f.handler.prWorkspacesLoaded = func([]models.Workspace) { cancel() }
	} else {
		cancel()
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/vcs-connections/"+provider+"/webhook", bytes.NewReader(payload))
	if provider == "github" {
		c.Request.Header.Set("X-GitHub-Event", event)
		c.Request.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
		f.handler.HandleInstallationWebhook(c)
		return
	}
	c.Request.SetBasicAuth("stackweaver", f.adoSecret)
	f.handler.HandleAzureDevOpsWebhook(c)
}

func TestSlowDelivery_QueuesItsRunsAfterTheSenderHangsUp(t *testing.T) {
	f := setupCapture(t)
	for _, tt := range []struct {
		name, provider, event string
		body                  func(string) map[string]any
		ws                    *models.Workspace
	}{
		{"GitHub push", "github", "push", f.githubPush, f.wsApp},
		{"GitHub pull request", "github", "pull_request", f.githubPullRequest, f.wsApp},
		{"Azure DevOps push", "azure-devops", "push", f.adoPush, f.wsADO},
		{"Azure DevOps pull request", "azure-devops", "pull_request", f.adoPullRequest, f.wsADO},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.reset(t)
			f.hangUp(t, tt.provider, tt.event, tt.body(captureHead))
			if got := len(f.pairs(t, tt.ws)); got != 1 {
				t.Errorf("%d runs after the sender hung up, want 1", got)
			}
		})
	}
}

// The files a pull request changes still decide what it plans when the sender hangs up: an
// unanswered comparison would plan every workspace.
func TestSlowDelivery_KeepsItsPathRules(t *testing.T) {
	f := setupCapture(t)
	a, b := f.pathWorkspaces(t)
	f.compareFiles = compareJSON("a/main.tf")
	f.hangUp(t, "github", "pull_request", f.githubPullRequest(captureHead))
	if gotA, gotB := len(f.pairs(t, a)), len(f.pairs(t, b)); gotA != 1 || gotB != 0 {
		t.Errorf("runs in a and b = %d and %d, want 1 and 0", gotA, gotB)
	}
}

// One workspace's capture lock is held past the time a capture may take: its run is not created,
// the other workspace's is, and the event says which is which.
func TestSlowDelivery_EventNamesOnlyTheWorkspacesWithARun(t *testing.T) {
	f := setupCapture(t)
	// Long enough for the free workspace's capture on a loaded host.
	f.handler.captureTimeout = 5 * time.Second
	a, b := f.pathWorkspaces(t)
	// The fixture's own workspace matches every change.
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", f.wsApp.ID).Update("auto_queue_runs", false).Error; err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		event string
		body  map[string]any
	}{
		{"push", "push", func() map[string]any {
			body := f.githubPush(captureHead)
			body["commits"].([]map[string]any)[0]["modified"] = []string{"a/main.tf", "b/main.tf"}
			return body
		}()},
		{"pull request", "pull_request", f.githubPullRequest(captureHead)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.db.Where("repository = ?", f.repo).Delete(&models.WebhookEvent{})
			f.compareFiles = compareJSON("a/main.tf", "b/main.tf")
			blocker := f.db.Begin()
			defer blocker.Rollback()
			if err := lockCapture(blocker, a.ID); err != nil {
				t.Fatal(err)
			}
			before := len(f.pairs(t, b))
			f.github(t, tt.event, tt.body)
			if got := len(f.pairs(t, b)) - before; got != 1 {
				t.Fatalf("workspace b got %d runs, want 1", got)
			}
			events := eventsFor(t, f.installationWebhookFixture, f.repo)
			if len(events) != 1 {
				t.Fatalf("%d events, want 1", len(events))
			}
			ev := events[0]
			if ev.Status != "failed" || !strings.HasSuffix(ev.Message, "1 workspace(s) triggered: "+b.Name) ||
				!strings.Contains(ev.Message, "1 workspace(s) failed to queue: "+a.Name) {
				t.Errorf("event = %s %q, want failed, naming %s as triggered and %s as not queued", ev.Status, ev.Message, b.Name, a.Name)
			}
		})
	}
}

// lockCapture holds a workspace's capture lock on tx, as CreateCapturedContext does.
func lockCapture(tx *gorm.DB, workspaceID string) error {
	return tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "capture:"+workspaceID).Error
}
