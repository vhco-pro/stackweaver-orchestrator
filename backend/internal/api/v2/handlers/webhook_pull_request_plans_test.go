// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// auto-queue-runs decides what a push does and speculative-enabled what a pull request does; as in
// Terraform Enterprise, neither setting changes the other.
func TestWebhook_PushesAndPullRequestsFollowTheirOwnSetting(t *testing.T) {
	f := setupCapture(t)
	providers := []struct {
		name              string
		ws                *models.Workspace
		push, pullRequest func()
	}{
		{"GitHub", f.wsApp, func() { f.github(t, "push", f.githubPush(captureHead)) }, func() { f.github(t, "pull_request", f.githubPullRequest(captureHead)) }},
		{"Azure DevOps", f.wsADO, func() { f.azure(t, f.adoPush(captureHead)) }, func() { f.azure(t, f.adoPullRequest(captureHead)) }},
	}
	for _, p := range providers {
		for _, autoQueue := range []bool{true, false} {
			for _, speculative := range []bool{true, false} {
				name := p.name
				if autoQueue {
					name += ", auto-queue"
				}
				if speculative {
					name += ", speculative"
				}
				t.Run(name, func(t *testing.T) {
					f.reset(t)
					if err := f.db.Model(&models.Workspace{}).Where("id = ?", p.ws.ID).
						Updates(map[string]any{"auto_queue_runs": autoQueue, "speculative_enabled": speculative}).Error; err != nil {
						t.Fatal(err)
					}
					p.push()
					p.pullRequest()
					var pushed, planned bool
					for _, pair := range f.pairs(t, p.ws) {
						if pair.cv.Speculative {
							planned = true
						} else {
							pushed = true
						}
					}
					if pushed != autoQueue || planned != speculative {
						t.Errorf("the push queued a run: %t, want %t; the pull request planned: %t, want %t", pushed, autoQueue, planned, speculative)
					}
				})
			}
		}
	}
}

func TestWebhookClosesOnlyItsPendingPullRequestRuns(t *testing.T) {
	f := setupCapture(t)
	for _, provider := range []string{"GitHub", "Azure DevOps"} {
		t.Run(provider, func(t *testing.T) {
			f.reset(t)
			ws := f.wsApp
			deliver := func(number int, head string, closed bool) {
				body := f.githubPullRequest(head)
				body["number"] = number
				if closed {
					body["action"] = "closed"
				}
				f.github(t, "pull_request", body)
			}
			if provider == "Azure DevOps" {
				ws = f.wsADO
				deliver = func(number int, head string, closed bool) {
					body := f.adoPullRequest(head)
					resource := body["resource"].(map[string]any)
					resource["pullRequestId"] = number
					if closed {
						resource["status"] = "abandoned"
					}
					f.azure(t, body)
				}
			}
			deliver(7, captureHead, false)
			finished := f.pairs(t, ws)[0].run.ID
			if err := f.db.Model(&models.Run{}).Where("id = ?", finished).Update("status", models.RunStatusPlannedAndFinished).Error; err != nil {
				t.Fatal(err)
			}
			deliver(7, prBaseSHA, false)
			deliver(8, prBaseSHA, false)
			if provider == "GitHub" {
				body := f.githubPullRequest(prBaseSHA)
				body["action"] = "closed"
				body["installation"] = map[string]any{"id": f.instB}
				f.github(t, "pull_request", body)
				if got := f.pairs(t, ws)[1].run.Status; got != models.RunStatusPending {
					t.Errorf("a different installation closed PR 7's run: %s", got)
				}
				events := eventsFor(t, f.installationWebhookFixture, f.repo)
				if len(events) == 0 {
					t.Fatal("no webhook events recorded")
				}
				if event := events[len(events)-1]; event.Status != "ignored" {
					t.Errorf("close from an installation without a matching workspace posted %s (%q), want ignored", event.Status, event.Message)
				}
			}
			deliver(7, prBaseSHA, true)
			deliver(7, prBaseSHA, true)

			pairs := f.pairs(t, ws)
			if len(pairs) != 3 {
				t.Fatalf("got %d runs after closing PR 7, want 3", len(pairs))
			}
			for i, want := range []models.RunStatus{models.RunStatusPlannedAndFinished, models.RunStatusCancelled, models.RunStatusPending} {
				if got := pairs[i].run.Status; got != want {
					t.Errorf("run %d for PR %d: got %s, want %s", i, pairs[i].cv.PRNumber, got, want)
				}
			}
		})
	}
}

func TestWebhookRetargetsPullRequestWithoutANewHead(t *testing.T) {
	f := setupCapture(t)
	for _, provider := range []string{"GitHub", "Azure DevOps"} {
		t.Run(provider, func(t *testing.T) {
			f.reset(t)
			ws := f.wsApp
			deliver := func(branch string) {
				body := f.githubPullRequest(captureHead)
				if branch != "main" {
					body["action"] = "edited"
					body["changes"] = map[string]any{"base": map[string]any{"ref": map[string]any{"from": "main"}}}
				}
				body["pull_request"].(map[string]any)["base"].(map[string]any)["ref"] = branch
				f.github(t, "pull_request", body)
			}
			if provider == "Azure DevOps" {
				ws = f.wsADO
				deliver = func(branch string) {
					body := f.adoPullRequest(captureHead)
					body["resource"].(map[string]any)["targetRefName"] = "refs/heads/" + branch
					f.azure(t, body)
				}
			}
			next := &models.Workspace{
				ProjectID: ws.ProjectID, Name: "retarget-" + ws.Name, VCSConnectionID: ws.VCSConnectionID,
				VCSRepository: ws.VCSRepository, VCSBranch: "release", SpeculativeEnabled: true, ExecutionMode: "remote",
			}
			if err := f.db.Create(next).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Delete(&models.Run{}, "workspace_id = ?", next.ID)
				f.db.Delete(&models.ConfigurationVersion{}, "workspace_id = ?", next.ID)
				f.db.Delete(next, "id = ?", next.ID)
			})
			deliver("main")
			old := f.pairs(t, ws)[0].run.ID
			if provider == "GitHub" {
				body := f.githubPullRequest(prBaseSHA)
				body["action"] = "edited"
				body["changes"] = map[string]any{"title": map[string]any{"from": "old title"}}
				f.github(t, "pull_request", body)
				if pairs := f.pairs(t, ws); len(pairs) != 1 || pairs[0].run.Status != models.RunStatusPending {
					t.Fatal("title edit changed the queued plans")
				}
			}
			deliver("release")
			deliver("release")
			if pairs := f.pairs(t, next); len(pairs) != 1 || pairs[0].cv.CommitHash != captureHead {
				t.Errorf("got %d plans on the new base, want one at the unchanged head", len(pairs))
			}
			if got := statusOf(t, f, old); got != models.RunStatusCancelled {
				t.Errorf("old base run is %s, want canceled", got)
			}
		})
	}
}

func TestWebhookPullRequestStatusUsesConfiguredAppURL(t *testing.T) {
	f := setupCapture(t)
	t.Setenv("STACKWEAVER_BASE_URL", "")
	t.Setenv("STACKWEAVER_APP_URL", "https://app.example.test/")
	f.handler.statusService = vcs.NewGitHubStatusService(f.githubManager.GetService())
	posted := make(chan string, 1)
	f.githubMux.HandleFunc("POST /repos/{owner}/{repo}/statuses/{sha}", func(w http.ResponseWriter, r *http.Request) {
		var status struct {
			TargetURL string `json:"target_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&status); err != nil {
			http.Error(w, "invalid status", http.StatusBadRequest)
			return
		}
		posted <- status.TargetURL
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	})

	f.github(t, "pull_request", f.githubPullRequest(captureHead))
	pairs := f.pairs(t, f.wsApp)
	if len(pairs) != 1 {
		t.Fatalf("queued %d runs, want one", len(pairs))
	}
	want := "https://app.example.test/app/" + f.org.Name + "/workspaces/" + f.wsApp.Name + "/runs/" + pairs[0].run.ID
	select {
	case got := <-posted:
		if got != want {
			t.Errorf("status link = %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pending status was posted")
	}
}
