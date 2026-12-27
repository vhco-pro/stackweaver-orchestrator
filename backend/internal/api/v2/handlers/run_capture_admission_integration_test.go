// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestWebhookCaptureAdmission(t *testing.T) {
	for _, change := range []string{"disconnect", "relink same repository", "branch", "speculative setting"} {
		t.Run(change, func(t *testing.T) {
			f := setupCapture(t)
			f.github(t, "pull_request", f.githubPullRequest(captureHead))
			ws := f.wsApp
			before := f.pairs(t, ws)
			if len(before) != 1 {
				t.Fatalf("seed delivery created %d pairs, want one", len(before))
			}
			called := false
			f.handler.prWorkspacesLoaded = func(_ []models.Workspace) {
				called = true
				update := func(edit repository.WorkspaceVCSUpdate) {
					t.Helper()
					if _, _, err := repository.NewWorkspaceRepository(f.db).UpdateVCSLink(t.Context(), ws.ID, edit); err != nil {
						t.Fatal(err)
					}
				}
				switch change {
				case "disconnect":
					update(repository.WorkspaceVCSUpdate{Disconnect: true})
				case "relink same repository":
					update(repository.WorkspaceVCSUpdate{Disconnect: true})
					update(repository.WorkspaceVCSUpdate{ConnectionID: ws.VCSConnectionID, Repository: &ws.VCSRepository, Branch: &ws.VCSBranch})
				case "branch":
					branch := "release"
					update(repository.WorkspaceVCSUpdate{Branch: &branch})
				case "speculative setting":
					if err := f.db.Model(ws).Update("speculative_enabled", false).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			f.github(t, "pull_request", f.githubPullRequest(captureNext))
			after := f.pairs(t, ws)
			var versions int64
			if err := f.db.Model(&models.ConfigurationVersion{}).Where("workspace_id = ?", ws.ID).Count(&versions).Error; err != nil {
				t.Fatal(err)
			}
			if !called || len(after) != 1 || versions != 1 || after[0].run.ID != before[0].run.ID || after[0].run.Status != before[0].run.Status {
				t.Errorf("stale delivery after %s left %d runs and %d versions, want one unchanged pair (hook ran: %v)", change, len(after), versions, called)
			}
		})
	}
}

func TestWebhookCaptureAdmissionAcrossRepositories(t *testing.T) {
	f := setupCapture(t)
	f.github(t, "pull_request", f.githubPullRequest(captureHead))
	ws := f.wsApp
	first := f.pairs(t, ws)
	if len(first) != 1 {
		t.Fatalf("first delivery created %d pairs, want one", len(first))
	}
	other := f.repo + "-other"
	linked, _, err := repository.NewWorkspaceRepository(f.db).UpdateVCSLink(t.Context(), ws.ID, repository.WorkspaceVCSUpdate{Repository: &other})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("repository = ?", other).Delete(&models.WebhookEvent{}) })
	payload := f.githubPullRequest(captureHead)
	payload["repository"].(map[string]any)["full_name"] = other
	payload["pull_request"].(map[string]any)["head"].(map[string]any)["repo"].(map[string]any)["full_name"] = other
	f.github(t, "pull_request", payload)
	pairs := f.pairs(t, ws)
	if len(pairs) != 2 {
		t.Fatalf("second repository's delivery left %d pairs, want two", len(pairs))
	}
	if pairs[0].run.Status != first[0].run.Status {
		t.Error("second repository canceled the first repository's run")
	}
	cv := pairs[1].cv
	if cv.VCSLinkGeneration == nil || *cv.VCSLinkGeneration != linked.VCSLinkGeneration ||
		cv.VCSRepository != other || cv.VCSConnectionID == nil || *cv.VCSConnectionID != *ws.VCSConnectionID {
		t.Errorf("second version did not record generation %d, repository %q and its connection", linked.VCSLinkGeneration, other)
	}
}
