// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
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
