// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/stretchr/testify/require"
)

func TestWebhookCaptureFollowsDeliveryDefaultBranch(t *testing.T) {
	f := setupCapture(t)
	router := gin.New()
	const githubPath = "/api/v2/vcs-connections/github/webhook"
	const azurePath = "/api/v2/vcs-connections/azure-devops/webhook"
	router.POST(githubPath, f.handler.HandleInstallationWebhook)
	router.POST(azurePath, f.handler.HandleAzureDevOpsWebhook)

	for _, tc := range []struct {
		path string
		ws   *models.Workspace
	}{
		{githubPath, f.wsApp},
		{azurePath, f.wsADO},
	} {
		t.Run(tc.path, func(t *testing.T) {
			require.NoError(t, f.db.Model(tc.ws).Update("vcs_branch", "").Error)
			deliver := func(event, branch, defaultBranch, commit string) {
				t.Helper()
				var body map[string]any
				if tc.path == githubPath {
					if event == "push" {
						body = f.githubPush(commit)
						body["ref"] = "refs/heads/" + branch
					} else {
						body = f.githubPullRequest(commit)
						body["pull_request"].(map[string]any)["base"].(map[string]any)["ref"] = branch
					}
					if defaultBranch != "" {
						body["repository"].(map[string]any)["default_branch"] = defaultBranch
					}
				} else {
					if event == "push" {
						body = f.adoPush(commit)
						body["resource"].(map[string]any)["refUpdates"].([]map[string]any)[0]["name"] = "refs/heads/" + branch
					} else {
						body = f.adoPullRequest(commit)
						body["resource"].(map[string]any)["targetRefName"] = "refs/heads/" + branch
					}
					if defaultBranch != "" {
						body["resource"].(map[string]any)["repository"].(map[string]any)["defaultBranch"] = "refs/heads/" + defaultBranch
					}
				}
				payload, err := json.Marshal(body)
				require.NoError(t, err)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.path, bytes.NewReader(payload))
				if tc.path == githubPath {
					req.Header.Set("X-GitHub-Event", event)
					req.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
				} else {
					req.SetBasicAuth("stackweaver", f.adoSecret)
				}
				res := httptest.NewRecorder()
				router.ServeHTTP(res, req)
				require.Equal(t, http.StatusOK, res.Code, res.Body.String())
			}

			unauthenticated := httptest.NewRecorder()
			router.ServeHTTP(unauthenticated, httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.path, bytes.NewBufferString("{")))
			require.Equal(t, http.StatusUnauthorized, unauthenticated.Code)
			require.Empty(t, f.pairs(t, tc.ws))

			deliver("push", "main", "trunk", captureHead)
			require.Empty(t, f.pairs(t, tc.ws))
			for _, event := range []string{"push", "pull_request"} {
				deliver(event, "trunk", "", captureHead)
				require.Empty(t, f.pairs(t, tc.ws))
				var recorded models.WebhookEvent
				require.NoError(t, f.db.Where("repository = ? AND organization_id = ? AND event_type = ? AND commit = ?", tc.ws.VCSRepository, f.org.ID, event, captureHead).
					Order("created_at DESC").Take(&recorded).Error)
				require.Contains(t, recorded.Message, "workspaces following the default branch were not considered")
			}

			deliver("push", "trunk", "trunk", captureHead)
			pairs := f.pairs(t, tc.ws)
			require.Len(t, pairs, 1)
			require.Equal(t, "refs/heads/trunk", pairs[0].cv.FetchRef)
			require.Equal(t, captureHead, pairs[0].cv.CommitHash)
			item, err := coreansible.NewWorkItemService(f.db, nil).RequestConfigurationSnapshot(t.Context(), &pairs[0].run)
			require.NoError(t, err)
			runner := &RunnerAgentHandler{db: f.db, vcsRegistry: f.handler.vcsRegistry}
			art, err := runner.workItemArtifacts(t.Context(), item, &handoutGate{})
			require.NoError(t, err)
			require.NotNil(t, art.Clone)
			require.Empty(t, art.Clone.Branch)
			require.Equal(t, captureHead, art.Clone.Commit)
			require.Equal(t, "refs/heads/trunk", art.Clone.FetchRef)
			deliver("pull_request", "trunk", "trunk", captureNext)
			pairs = f.pairs(t, tc.ws)
			require.Len(t, pairs, 2)
			require.True(t, pairs[1].cv.Speculative)
			require.Equal(t, captureNext, pairs[1].cv.CommitHash)
		})
	}
}
