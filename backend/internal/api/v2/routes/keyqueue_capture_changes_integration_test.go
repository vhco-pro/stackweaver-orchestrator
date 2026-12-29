// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// TestKeyQueue_WorkspaceChangedMeanwhile proves that a delivery which waited acts on the workspace as it is
// when its run is created: not at all on one that takes its code from elsewhere or no longer runs on such a
// delivery, and with the current auto-apply.
func TestKeyQueue_WorkspaceChangedMeanwhile(t *testing.T) {
	queues := v2routes.NewKeyQueues()
	f := newCaptureRoutesFixture(t, queues)
	for _, provider := range []string{"github", "azure-devops"} {
		push := func(repo string) *http.Request { return f.push(provider, repo, commitID(1)) }
		pullRequest := func(repo string) *http.Request { return f.pullRequest(provider, repo, commitID(1), 7) }
		for i, c := range []struct {
			name     string
			delivery func(repo string) *http.Request
			change   map[string]any
			runs     int
		}{
			{"a push to a disconnected workspace", push, map[string]any{"vcs_connection_id": nil}, 0},
			{"a push to a workspace of another connection", push, map[string]any{"vcs_connection_id": f.anotherConnection(t)}, 0},
			{"a push to a workspace of another repository", push, map[string]any{"vcs_repository": "infra/other"}, 0},
			{"a push to a workspace of another branch", push, map[string]any{"vcs_branch": "release"}, 0},
			{"a push to a workspace that does not queue runs", push, map[string]any{"auto_queue_runs": false}, 0},
			{"a push to a workspace that does not plan pull requests", push, map[string]any{"speculative_enabled": false}, 1},
			{"a push to a workspace that does not apply by itself", push, map[string]any{"auto_apply": false}, 1},
			{"a pull request of another branch", pullRequest, map[string]any{"vcs_branch": "release"}, 0},
			{"a pull request of a workspace that does not plan them", pullRequest, map[string]any{"speculative_enabled": false}, 0},
			{"a pull request of a workspace that does not queue runs", pullRequest, map[string]any{"auto_queue_runs": false}, 1},
		} {
			t.Run(provider+" "+c.name, func(t *testing.T) {
				repo := "changed-" + string(rune('a'+i))
				ws := f.workspace(t, provider, provider+"-"+repo, repo)
				if err := f.db.Model(ws).UpdateColumn("auto_apply", true).Error; err != nil {
					t.Fatal(err)
				}
				// An edit holds the workspace's row until it commits, and the capture of the delivery waits for it.
				edit := f.db.Begin()
				t.Cleanup(func() { edit.Rollback() })
				if err := edit.Model(&models.Workspace{}).Where("id = ?", ws.ID).UpdateColumns(c.change).Error; err != nil {
					t.Fatal(err)
				}
				wait := f.serveAll(t, map[string]*http.Request{"delivery": c.delivery(repo)})
				dbtest.WaitUntilBlocked(t, f.db, dbtest.BackendPID(t, edit), nil)
				if err := edit.Commit().Error; err != nil {
					t.Fatal(err)
				}
				allAnswered(t, wait)
				var runs []models.Run
				if err := f.db.Find(&runs, "workspace_id = ?", ws.ID).Error; err != nil {
					t.Fatal(err)
				}
				if len(runs) != c.runs {
					t.Fatalf("the workspace has %d runs, want %d", len(runs), c.runs)
				}
				if _, off := c.change["auto_apply"]; off && runs[0].AutoApply {
					t.Error("the run applies by itself, which the workspace no longer does")
				}
				var failed int64
				if err := f.db.Model(&models.WebhookEvent{}).Where("repository = ? AND status = 'failed'", "infra/"+repo).Count(&failed).Error; err != nil {
					t.Fatal(err)
				}
				if failed != 0 {
					t.Error("the delivery is recorded as failed, want as one that did not match the workspace")
				}
			})
		}
	}
}

// anotherConnection seeds a second connection of the organization.
func (f *captureRoutesFixture) anotherConnection(t *testing.T) uuid.UUID {
	t.Helper()
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub, InstallationID: uuid.NewString()[:8], AccountName: uuid.NewString()[:8]}
	f.create(t, conn)
	return conn.ID
}

// TestKeyQueue_SlowWakeup proves that a wakeup of the launchers that takes long holds up neither the next
// capture of the workspace nor the delivery.
func TestKeyQueue_SlowWakeup(t *testing.T) {
	f := newCaptureRoutesFixture(t, v2routes.NewKeyQueues())
	ws := f.workspace(t, "github", "slow", "slow")
	woken, stalled := make(chan struct{}, 2), make(chan struct{})
	repository.SetRunWaker(func(uuid.UUID, bool) { woken <- struct{}{}; <-stalled })
	t.Cleanup(func() { repository.SetRunWaker(nil); close(stalled) })
	deliveries := map[string]*http.Request{commitID(1): f.push("github", "slow", commitID(1)), commitID(2): f.push("github", "slow", commitID(2))}
	for _, req := range deliveries {
		answered := make(chan struct{})
		go func() { f.serve(req); close(answered) }()
		eventually(t, "the delivery is answered", func() bool {
			select {
			case <-answered:
				return true
			default:
				return false
			}
		})
	}
	f.wantRuns(t, ws, deliveries)
	<-woken
	<-woken
}

// TestWebhookBodyLimit proves that a delivery larger than its route takes is answered 413, also when its
// length is not announced.
func TestWebhookBodyLimit(t *testing.T) {
	f := newCaptureRoutesFixture(t, v2routes.NewKeyQueues())
	for provider, limit := range map[string]int{"github": 25 << 20, "azure-devops": 10 << 20} {
		for _, announced := range []bool{true, false} {
			req := f.push(provider, "large", commitID(1))
			body := bytes.Repeat([]byte(" "), limit+1)
			req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			if !announced {
				req.ContentLength = -1
			}
			if w := f.serve(req); w.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("%s, length announced %t: a body over the limit answered %d %s, want 413", provider, announced, w.Code, w.Body)
			}
		}
	}
	if slices.Contains(f.runs(t, f.workspace(t, "github", "large", "large")), commitID(1)) {
		t.Error("a refused delivery created a run")
	}
}
