// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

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
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A verified GitHub delivery stamps every connection on its installation, whatever its type, moves
// the branch's checkpoint and records a pull request's head for the poller (AC-05, AC-14).
func TestGitHubDeliveriesAreSharedWithThePoller(t *testing.T) {
	f := setupCapture(t)
	polls, health := repository.NewVCSPollRepository(f.db), repository.NewVCSConnectionHealthRepository(f.db)
	f.handler.SetPolling(polls, health)
	stamped := func(conn *models.VCSConnection) *time.Time {
		t.Helper()
		h, err := health.Get(t.Context(), conn.ID)
		if err != nil {
			t.Fatal(err)
		}
		if h == nil {
			return nil
		}
		return h.LastWebhookAt
	}
	send := func(event string, payload map[string]any) {
		t.Helper()
		payload["installation"] = map[string]any{"id": f.instA}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/vcs-connections/github/webhook", bytes.NewReader(body))
		c.Request.Header.Set("X-GitHub-Event", event)
		c.Request.Header.Set("X-Hub-Signature-256", githubSign(body, f.secret))
		f.handler.HandleInstallationWebhook(c)
		if w.Code != http.StatusOK {
			t.Fatalf("%s delivery answered %d: %s", event, w.Code, w.Body)
		}
	}

	send("ping", map[string]any{})
	first := stamped(f.connA)
	if first == nil || stamped(f.connB) != nil {
		t.Fatalf("after a ping: stamped %v and %v, want only the installation's connection", first, stamped(f.connB))
	}

	repo := map[string]any{"full_name": f.repo}
	f.branchSHA = captureNext // asked for, because the push lists no commits
	send("push", map[string]any{"ref": "refs/heads/main", "before": captureHead, "after": captureNext, "repository": repo})
	cp, err := polls.EnsureCheckpoint(t.Context(), f.connA.ID, f.repo, "main")
	if err != nil {
		t.Fatal(err)
	}
	if cp.Commit != captureNext || cp.PreviousCommit != captureHead || !cp.Dispatched || cp.AdvancedBy != models.VCSChangeSourceWebhook {
		t.Errorf("checkpoint = %+v, want it moved to the pushed commit by the webhook", cp)
	}
	if now := stamped(f.connA); now == nil || !now.After(*first) {
		t.Errorf("the push stamped %v, want later than %v", now, first)
	}

	pull := map[string]any{"action": "opened", "number": 71, "repository": repo, "pull_request": map[string]any{
		"head": map[string]any{"ref": "feature", "sha": captureHead, "repo": repo}, "base": map[string]any{"ref": "main", "sha": captureNext},
	}}
	heads := func() models.PullHeads {
		t.Helper()
		var target models.VCSPollTarget
		if err := f.db.First(&target, "vcs_connection_id = ? AND repository = ?", f.connA.ID, f.repo).Error; err != nil {
			t.Fatal(err)
		}
		return target.PullHeads
	}
	send("pull_request", pull)
	if got := heads(); got != nil {
		t.Errorf("heads %v before the first list, want none, so that list is the baseline", got)
	}
	if err := f.db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id = ?", f.connA.ID).
		Update("pull_heads", models.PullHeads{70: captureHead}).Error; err != nil {
		t.Fatal(err)
	}
	send("pull_request", pull)
	if got := heads(); len(got) != 2 || got[71] != models.PullHeadRevision(captureHead, "main") {
		t.Errorf("heads %v, want the delivered head added", got)
	}

	// During dispatch the checkpoint should already have moved. A failure restores the
	// previous revision so the poller can retry.
	head := pull["pull_request"].(map[string]any)["head"].(map[string]any)
	head["sha"] = captureNext
	attempted := false
	const callback = "test:fail_webhook_pull_capture"
	if err := f.db.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		if cv, ok := tx.Statement.Dest.(*models.ConfigurationVersion); ok && cv.PRNumber == 71 {
			attempted = true
			if got := heads()[71]; got != models.PullHeadRevision(captureNext, "main") {
				t.Errorf("checkpoint during dispatch = %q, want the delivered revision", got)
			}
			_ = tx.AddError(context.DeadlineExceeded)
		}
	}); err != nil {
		t.Fatal(err)
	}
	send("pull_request", pull)
	if err := f.db.Callback().Create().Remove(callback); err != nil {
		t.Fatal(err)
	}
	if got := heads()[71]; !attempted || got != models.PullHeadRevision(captureHead, "main") {
		t.Errorf("attempted capture = %t, checkpoint = %q, want the previous revision restored", attempted, got)
	}
	head["sha"] = captureHead

	// A pull request from a fork is ignored, so it leaves no head behind either.
	pull["number"] = 72
	pull["pull_request"].(map[string]any)["head"].(map[string]any)["repo"] = map[string]any{"full_name": "contributor/infra"}
	send("pull_request", pull)
	if got := heads(); len(got) != 2 {
		t.Errorf("heads %v after a pull request from a fork, want them unchanged", got)
	}
	pull["number"], pull["action"] = 71, "closed"
	send("pull_request", pull)
	if got := heads(); len(got) != 2 || got[70] != captureHead || got[71] != models.ClosedPullHead {
		t.Errorf("heads %v after closing PR 71, want PR 70 and the checkpoint marking PR 71 closed", got)
	}
}

// An Azure DevOps delivery does the same: it moves the branch's checkpoint by its oldObjectId, is
// ignored when the branch is past it, and records a pull request's head (AC-05, AC-06, AC-14).
func TestAzureDevOpsDeliveriesAreSharedWithThePoller(t *testing.T) {
	f := setupCapture(t)
	polls, health := repository.NewVCSPollRepository(f.db), repository.NewVCSConnectionHealthRepository(f.db)
	f.handler.SetPolling(polls, health)
	compared := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/refs") { // whether the branch was moved back
			_, _ = w.Write([]byte(`{"value":[{"name":"refs/heads/main","objectId":"` + captureNext + `"}]}`))
			return
		}
		compared++
		if q := r.URL.Query(); q.Get("baseVersion") != captureNext || q.Get("targetVersion") != captureHead {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = w.Write([]byte(`{"aheadCount":0,"behindCount":1,"allChangesIncluded":true,"changes":[]}`))
	}))
	t.Cleanup(server.Close)
	f.handler.azureDevOpsManager.SetEndpoint(server.URL)
	repo := f.wsADO.VCSRepository
	push := func(ref, before, after string) {
		t.Helper()
		body := f.adoPush(after)
		body["resource"].(map[string]any)["refUpdates"] = []map[string]any{{"name": ref, "oldObjectId": before, "newObjectId": after}}
		f.azure(t, body)
	}
	at := func(commit string) {
		t.Helper()
		cp, err := polls.EnsureCheckpoint(t.Context(), f.ado.ID, repo, "main")
		if err != nil {
			t.Fatal(err)
		}
		if cp.Commit != commit || !cp.Dispatched || cp.AdvancedBy != models.VCSChangeSourceWebhook {
			t.Errorf("checkpoint = %+v, want it at %s, dispatched by the webhook", cp, commit)
		}
	}

	const unseen = "9999999999999999999999999999999999999999"
	push("refs/heads/main", "0000000000000000000000000000000000000000", captureHead)
	at(captureHead)
	push("refs/heads/main", captureHead, captureNext)
	at(captureNext)
	if got := len(f.pairs(t, f.wsADO)); got != 2 || compared != 0 {
		t.Fatalf("two pushes in a row made %d runs and %d comparisons, want 2 and 0", got, compared)
	}
	push("refs/heads/main", unseen, captureHead) // late: main is already past it
	at(captureNext)
	pairs := f.pairs(t, f.wsADO)
	if len(pairs) != 2 || pairs[1].run.Status != models.RunStatusPending || compared != 1 {
		t.Errorf("after the late push: %d runs, the last %s, %d comparisons; want 2, pending and 1", len(pairs), pairs[len(pairs)-1].run.Status, compared)
	}
	var event models.WebhookEvent
	if err := f.db.Where("repository = ?", repo).Order("created_at DESC").First(&event).Error; err != nil {
		t.Fatal(err)
	}
	if event.Status != "ignored" || !strings.Contains(event.Message, captureNext) {
		t.Errorf("the late push is recorded %s %q, want ignored naming %s", event.Status, event.Message, captureNext)
	}
	h, err := health.Get(t.Context(), f.ado.ID)
	if err != nil || h == nil || h.LastWebhookAt == nil {
		t.Errorf("health %+v, %v, want the deliveries stamped", h, err)
	}

	// A tag is no branch and gets no checkpoint.
	push("refs/tags/v1", unseen, captureNext)
	var branches []string
	if err := f.db.Model(&models.VCSRefCheckpoint{}).Joins("JOIN vcs_poll_targets t ON t.id = target_id").
		Where("t.vcs_connection_id = ?", f.ado.ID).Pluck("branch", &branches).Error; err != nil {
		t.Fatal(err)
	}
	if len(branches) != 1 || branches[0] != "main" {
		t.Errorf("checkpoints of %v, want only main", branches)
	}

	target := f.db.Model(&models.VCSPollTarget{}).Where("vcs_connection_id = ? AND repository = ?", f.ado.ID, repo)
	if err := target.Session(&gorm.Session{}).Update("pull_heads", models.PullHeads{6: captureHead}).Error; err != nil {
		t.Fatal(err)
	}
	f.azure(t, f.adoPullRequest(captureHead))
	// A pull request from a fork is ignored, so it leaves no head behind.
	fork := f.adoPullRequest(captureHead)
	fork["resource"].(map[string]any)["pullRequestId"] = 8
	fork["resource"].(map[string]any)["forkSource"] = map[string]any{"name": "refs/heads/feature"}
	f.azure(t, fork)
	var stored models.VCSPollTarget
	if err := target.Session(&gorm.Session{}).First(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if len(stored.PullHeads) != 2 || stored.PullHeads[7] != models.PullHeadRevision(captureHead, "main") {
		t.Errorf("heads %v, want only the head of the repository's own pull request added", stored.PullHeads)
	}
}
