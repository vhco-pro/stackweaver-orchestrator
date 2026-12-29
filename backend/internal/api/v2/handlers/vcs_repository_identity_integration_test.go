// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

func TestWebhookFillsRepositoryIdentityUsingCaptureEvidence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hasCapture  bool
		commitReply int
		wantID      string
		wantStatus  string
	}{
		{name: "never captured", wantID: "42"},
		{name: "captured commit present", hasCapture: true, commitReply: http.StatusOK, wantID: "42"},
		{name: "captured commit absent", hasCapture: true, commitReply: http.StatusNotFound, wantStatus: "confirm-repository"},
		{name: "provider unavailable", hasCapture: true, commitReply: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupCapture(t)
			const lastCommit = "0123456789abcdef0123456789abcdef01234567"
			if tc.hasCapture {
				require.NoError(t, f.db.Create(&models.ConfigurationVersion{
					WorkspaceID: f.wsApp.ID, Source: "tfe-vcs", Status: models.ConfigurationVersionStatusUploaded, CommitHash: lastCommit,
				}).Error)
			}
			authenticated := func(w http.ResponseWriter, r *http.Request) bool {
				if r.Header.Get("Authorization") != "Bearer ghs-of-"+strconv.FormatInt(f.instA, 10) {
					w.WriteHeader(http.StatusUnauthorized)
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				return true
			}
			f.githubMux.HandleFunc("GET /repos/"+f.repo, func(w http.ResponseWriter, r *http.Request) {
				if authenticated(w, r) {
					_, _ = fmt.Fprintf(w, `{"id":42,"full_name":%q}`, f.repo)
				}
			})
			f.githubMux.HandleFunc("GET /repositories/42/commits/"+lastCommit, func(w http.ResponseWriter, r *http.Request) {
				if !authenticated(w, r) {
					return
				}
				if tc.commitReply != http.StatusOK {
					w.WriteHeader(tc.commitReply)
					return
				}
				_, _ = fmt.Fprintf(w, `{"sha":%q}`, lastCommit)
			})
			for _, deliveryID := range []int{99, 42} {
				body := f.githubPush(captureNext)
				body["repository"] = map[string]any{"id": deliveryID, "full_name": f.repo, "default_branch": "main"}
				deliverIdentityWebhook(t, f, "github", body)

				var stored models.Workspace
				require.NoError(t, f.db.Take(&stored, "id = ?", f.wsApp.ID).Error)
				if deliveryID == 99 {
					require.Nil(t, stored.VCSRepositoryID, "an older delivery cannot bind the workspace to its payload ID")
					require.Nil(t, stored.VCSRepositoryStatus)
					continue
				}
				if tc.wantID == "" {
					require.Nil(t, stored.VCSRepositoryID)
				} else {
					require.NotNil(t, stored.VCSRepositoryID)
					require.Equal(t, tc.wantID, *stored.VCSRepositoryID)
				}
				if tc.wantStatus == "" {
					require.Nil(t, stored.VCSRepositoryStatus)
				} else {
					require.NotNil(t, stored.VCSRepositoryStatus)
					require.Equal(t, tc.wantStatus, *stored.VCSRepositoryStatus)
				}
			}
		})
	}
}

func TestGitHubRepositoryRenameWebhookUpdatesTrackedName(t *testing.T) {
	f := setupCapture(t)
	const id = "42"
	oldName, newName := f.repo, f.repo+"-renamed"
	require.NoError(t, f.db.Model(f.wsApp).UpdateColumn("vcs_repository_id", id).Error)
	require.NoError(t, f.db.Model(f.connB).UpdateColumn("account_name", f.connA.AccountName).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(&models.WebhookEvent{}, "organization_id = ? AND repository = ?", f.org.ID, newName).Error)
	})
	for name, repoID := range map[string]int{oldName: 43, newName: 42} {
		f.githubMux.HandleFunc("GET /repos/"+name, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer ghs-of-"+strconv.FormatInt(f.instA, 10) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"id":%d,"full_name":%q}`, repoID, name)
		})
	}
	deliver := func(action, name string, installation int64) {
		t.Helper()
		f.github(t, "repository", map[string]any{
			"action":       action,
			"repository":   map[string]any{"id": 42, "full_name": name},
			"installation": map[string]any{"id": installation},
		})
	}
	current := func() *string {
		t.Helper()
		var stored models.Workspace
		require.NoError(t, f.db.Take(&stored, "id = ?", f.wsApp.ID).Error)
		require.Equal(t, new(id), stored.VCSRepositoryID)
		require.Equal(t, oldName, stored.VCSRepository)
		return stored.VCSRepositoryCurrent
	}

	deliver("edited", newName, f.instA)
	deliver("renamed", newName, f.instB)
	require.Nil(t, current())
	deliver("renamed", newName, f.instA)
	require.Equal(t, new(newName), current())
	deliver("renamed", newName, f.instA)
	deliver("renamed", oldName, f.instA)
	require.Equal(t, new(newName), current())

	var events []models.WebhookEvent
	require.NoError(t, f.db.Where("organization_id = ? AND event_type = 'renamed'", f.org.ID).Find(&events).Error)
	require.Len(t, events, 1)
	require.Equal(t, newName, events[0].Repository)
	var runs int64
	require.NoError(t, f.db.Model(&models.Run{}).Where("workspace_id = ?", f.wsApp.ID).Count(&runs).Error)
	require.Zero(t, runs)
}

func TestWebhookMatchesPushByRepositoryIdentity(t *testing.T) {
	for _, azure := range []bool{false, true} {
		provider := "github"
		if azure {
			provider = "azure-devops"
		}
		t.Run(provider, func(t *testing.T) {
			f := setupCapture(t)
			f.handler.SetPolling(repository.NewVCSPollRepository(f.db), repository.NewVCSConnectionHealthRepository(f.db))
			ws := f.wsApp
			conn := f.connA
			repoID, replacementID := "42", "43"
			if azure {
				ws, conn = f.wsADO, f.ado
				repoID, replacementID = uuid.NewString(), uuid.NewString()
			}
			require.NoError(t, f.db.Model(conn).UpdateColumn("organization_scoped", false).Error)
			require.NoError(t, f.db.Model(conn).Association("AllowedProjects").Append(&models.Project{ID: ws.ProjectID}))
			oldName := ws.VCSRepository
			newName := oldName + "-renamed"
			require.NoError(t, f.db.Model(ws).Update("vcs_repository_id", repoID).Error)
			playbook := models.AnsiblePlaybook{
				ID: uuid.New(), ProjectID: ws.ProjectID, Name: "identity-playbook",
				VCSConnectionID: &conn.ID, VCSRepository: oldName, VCSRepositoryID: &repoID,
				VCSBranch: "main", PlaybookPath: "site.yml",
			}
			inventory := models.AnsibleInventory{
				ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &ws.ProjectID, Name: "identity-inventory", Type: models.InventoryTypeVCS,
				VCSConnectionID: &conn.ID, VCSRepository: oldName, VCSRepositoryID: &repoID,
				VCSBranch: "main", InventoryPath: "hosts.yml",
			}
			require.NoError(t, f.db.Create(&playbook).Error)
			t.Cleanup(func() {
				f.db.Delete(&models.WorkItem{}, "playbook_id = ?", playbook.ID)
				f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID)
			})
			require.NoError(t, f.db.Create(&inventory).Error)
			t.Cleanup(func() {
				f.db.Delete(&models.WorkItem{}, "inventory_id = ?", inventory.ID)
				f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID)
				f.db.Delete(&models.WebhookEvent{}, "organization_id = ? AND repository = ?", f.org.ID, newName)
			})
			for _, delivery := range []struct {
				name, repo, id, commit string
				want                   int64
			}{
				{"replacement", oldName, replacementID, captureHead, 0},
				{"rename", newName, repoID, captureNext, 1},
			} {
				t.Run(delivery.name, func(t *testing.T) {
					body := f.githubPush(delivery.commit)
					body["repository"] = map[string]any{
						"id": json.Number(delivery.id), "full_name": delivery.repo, "default_branch": "main",
					}
					if azure {
						body = f.adoPush(delivery.commit)
						repo := body["resource"].(map[string]any)["repository"].(map[string]any)
						_, name, _ := strings.Cut(delivery.repo, "/")
						repo["id"], repo["name"] = delivery.id, name
					}
					deliverIdentityWebhook(t, f, provider, body)

					var runs int64
					require.NoError(t, f.db.Model(&models.ConfigurationVersion{}).
						Joins("JOIN runs ON runs.configuration_version_id = configuration_versions.id").
						Where("runs.workspace_id = ? AND configuration_versions.commit_hash = ?", ws.ID, delivery.commit).Count(&runs).Error)
					var syncs []models.WorkItem
					require.NoError(t, f.db.Where("playbook_id = ? OR inventory_id = ?", playbook.ID, inventory.ID).Find(&syncs).Error)
					if delivery.want == 1 {
						require.Len(t, syncs, 2)
						require.ElementsMatch(t, []string{models.WorkItemPlaybookSnapshot, models.WorkItemInventoryFileSync},
							[]string{syncs[0].Kind, syncs[1].Kind})
					} else {
						require.Empty(t, syncs)
					}
					require.Equal(t, delivery.want, runs)
					var events int64
					require.NoError(t, f.db.Model(&models.WebhookEvent{}).
						Where("organization_id = ? AND repository = ? AND event_type = ?", f.org.ID, delivery.repo, "push").Count(&events).Error)
					require.EqualValues(t, 1, events, "one push event is recorded for the organization")
				})
			}
		})
	}
}

func TestWebhookMatchesTagByRepositoryIdentity(t *testing.T) {
	f := setupCapture(t)
	capture := setupModuleCapture(t)
	module := capture.module
	require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", capture.vcsConn).
		Updates(map[string]any{"installation_id": f.connA.InstallationID, "provider": models.VCSProviderGitHub}).Error)
	require.NoError(t, f.db.Model(module).
		Updates(map[string]any{"vcs_repository": f.repo, "vcs_repository_id": "42"}).Error)
	modules := repository.NewModuleRepository(f.db)
	f.handler.moduleRepo = modules
	f.handler.registryPublisher = &RegistryPublishingHandler{
		moduleRepo: modules, moduleVersionRepo: capture.versions, workItems: f.handler.workItems,
	}
	for _, delivery := range []struct {
		name, repo, tag string
		id              int
		want            int64
	}{
		{"replacement", f.repo, "v1.0.0", 43, 0},
		{"rename", f.repo + "-renamed", "v2.0.0", 42, 1},
	} {
		t.Run(delivery.name, func(t *testing.T) {
			body := f.githubPush(captureHead)
			body["ref"] = "refs/tags/" + delivery.tag
			body["repository"] = map[string]any{"id": delivery.id, "full_name": delivery.repo}
			deliverIdentityWebhook(t, f, "github", body)
			var items []models.WorkItem
			require.NoError(t, f.db.Where("module_id = ? AND kind = ? AND requested_ref = ?", module.ID,
				models.WorkItemModuleTagSnapshot, delivery.tag).Find(&items).Error)
			require.Len(t, items, int(delivery.want))
			version := strings.TrimPrefix(delivery.tag, "v")
			if delivery.want == 0 {
				require.False(t, capture.versions.Exists(module.ID, version))
				return
			}

			// Give the queued capture to the fixture launcher, which has its own pool.
			item := &items[0]
			require.NoError(t, f.db.Model(item).Update("agent_pool_id", capture.poolA).Error)
			require.Contains(t, capture.offeredTo(t, "a2"), item.ID)
			capture.claim(t, "a2", item.ID, "identity-tag")
			const config = `variable "renamed" {}`
			require.Equal(t, http.StatusOK, capture.uploadAs(t, "identity-tag", item.ID, captureCommit, moduleTarball(t, config)))
			capture.completeAs(t, "identity-tag", item.ID, captureCommit)
			_, contents := capture.published(t, version)
			require.Equal(t, config, contents)
		})
	}
}

func deliverIdentityWebhook(t *testing.T, f *captureFixture, provider string, body map[string]any) {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	router := gin.New()
	path := "/api/v2/vcs-connections/" + provider + "/webhook"
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(payload))
	if provider == "github" {
		router.POST(path, f.handler.HandleInstallationWebhook)
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-Hub-Signature-256", githubSign(payload, f.secret))
	} else {
		router.POST(path, f.handler.HandleAzureDevOpsWebhook)
		req.SetBasicAuth("stackweaver", f.adoSecret)
	}
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	require.Equal(t, http.StatusOK, res.Code, res.Body.String())
}
