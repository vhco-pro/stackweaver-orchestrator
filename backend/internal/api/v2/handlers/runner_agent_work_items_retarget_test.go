// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/stretchr/testify/require"
)

func TestModuleSnapshotKeepsItsRepository(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		tracked, retarget, changeConnection bool
	}{
		{name: "tracked rename", tracked: true},
		{name: "tracked relink", tracked: true, retarget: true},
		{name: "relink before identity backfill", retarget: true},
		{name: "connection change before identity backfill", changeConnection: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := setupCapture(t)
			f := setupModuleCapture(t)
			old, renamed, replacement := "acme/old", "acme/renamed", "acme/replacement"
			const tag = "v1.0.0"
			require.NoError(t, f.db.Model(&models.VCSConnection{}).Where("id = ?", f.vcsConn).
				Updates(map[string]any{"installation_id": hook.connA.InstallationID, "provider": models.VCSProviderGitHub, "account_name": "acme"}).Error)
			require.NoError(t, f.db.Model(f.module).Update("vcs_repository", old).Error)
			if tc.tracked {
				require.NoError(t, f.db.Model(f.module).Update("vcs_repository_id", "42").Error)
			}
			t.Cleanup(func() {
				require.NoError(t, f.db.Delete(&models.WebhookEvent{}, "organization_id IN ? AND repository IN ?",
					[]string{f.orgA.String(), hook.org.ID.String()}, []string{old, renamed, replacement}).Error)
			})
			hook.handler.moduleRepo = repository.NewModuleRepository(f.db)
			hook.handler.registryPublisher = &RegistryPublishingHandler{
				moduleRepo: hook.handler.moduleRepo, moduleVersionRepo: f.versions, workItems: hook.handler.workItems,
			}
			delivery := hook.githubPush(captureHead)
			delivery["ref"] = "refs/tags/" + tag
			delivery["repository"] = map[string]any{"full_name": old}
			if tc.tracked {
				delivery["repository"].(map[string]any)["id"] = 42
			}
			deliverIdentityWebhook(t, hook, "github", delivery)
			var item models.WorkItem
			require.NoError(t, f.db.Take(&item, "module_id = ? AND requested_ref = ?", f.module.ID, tag).Error)
			require.NoError(t, f.db.Model(&item).Update("agent_pool_id", f.poolA).Error)
			require.Contains(t, f.offeredTo(t, "a2"), item.ID)
			token := f.claim(t, "a2", item.ID, "tracked-module")

			rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/repos/" + old:
					_, _ = fmt.Fprintf(w, `{"id":43,"full_name":%q}`, old)
				case "/repos/" + renamed:
					_, _ = fmt.Fprintf(w, `{"id":42,"full_name":%q}`, renamed)
				case "/repos/" + replacement:
					_, _ = fmt.Fprintf(w, `{"id":50,"full_name":%q}`, replacement)
				case "/installation/repositories":
					_, _ = fmt.Fprintf(w, `{"repositories":[{"id":42,"full_name":%q}]}`, renamed)
				default:
					hook.githubAPI.Config.Handler.ServeHTTP(w, r)
				}
			}))
			t.Cleanup(rest.Close)
			hook.githubManager.SetEndpoints(rest.URL, rest.URL)
			f.h.vcsRegistry = hook.handler.vcsRegistry
			if tc.retarget {
				require.NoError(t, f.db.Model(f.module).Updates(map[string]any{
					"vcs_repository": replacement, "vcs_repository_id": "50",
				}).Error)
			}
			if tc.changeConnection {
				conn := models.VCSConnection{
					ID: uuid.New(), OrganizationID: f.orgA, Provider: models.VCSProviderGitHub,
					InstallationID: "7102", AccountName: "acme",
				}
				require.NoError(t, f.db.Create(&conn).Error)
				t.Cleanup(func() {
					require.NoError(t, f.db.Model(f.module).Where("vcs_connection_id = ?", conn.ID).
						Update("vcs_connection_id", f.vcsConn).Error)
					require.NoError(t, f.db.Delete(&conn).Error)
				})
				require.NoError(t, f.db.Model(f.module).Updates(map[string]any{
					"vcs_connection_id": conn.ID, "vcs_repository_id": "43",
				}).Error)
			}

			git := gitfixture.NewHTTPS(t)
			original, other := `variable "original" {}`, `variable "replacement" {}`
			for path, content := range map[string]*string{renamed: &original, replacement: &other, old: &other} {
				repo := gitfixture.NewRepo(t, git.Root, path+".git")
				repo.Commit(map[string]*string{"main.tf": content})
				repo.Git("tag", tag)
				repo.Git("push", "origin", "refs/tags/"+tag)
			}
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+token.Token {
					http.Error(w, "wrong executor token", http.StatusUnauthorized)
					return
				}
				r.Header.Set("X-Test-Key", "tracked-module")
				if !strings.HasSuffix(r.URL.Path, "/artifacts") {
					f.r.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				f.r.ServeHTTP(rec, r)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(rec.Code)
				if rec.Code != http.StatusOK {
					_, _ = w.Write(rec.Body.Bytes())
					return
				}
				var art runnercontract.WorkItemArtifacts
				if err := json.Unmarshal(rec.Body.Bytes(), &art); err != nil || art.Clone == nil {
					t.Errorf("decoding clone inputs: %v", err)
					return
				}
				clone, err := url.Parse(art.Clone.URL)
				if err != nil || clone.Host != "github.com" {
					t.Errorf("unexpected clone URL %q", art.Clone.URL)
					return
				}
				// Keep the path the API handed out and send Git to the local fixture.
				art.Clone.URL = git.Address + clone.EscapedPath()
				art.Clone.CACertificate = git.CA
				_ = json.NewEncoder(w).Encode(art)
			}))
			t.Cleanup(api.Close)
			result := syncexec.Execute(t.Context(), executor.NewClient(api.URL, token.Token, f.runnerA2.ID.String()),
				item.ID, syncexec.Options{WorkRoot: t.TempDir()})
			if tc.retarget || tc.changeConnection {
				require.False(t, f.versions.Exists(f.module.ID, "1.0.0"))
				require.Equal(t, "failed", result.Status, result.ErrorMessage)
				stored := f.reload(t, item.ID)
				require.Equal(t, models.WorkItemStatusFailed, stored.Status)
				require.Equal(t, workItemRepositoryChanged, stored.ErrorMessage)
				require.Empty(t, git.Requests())
				return
			}
			require.Equal(t, "completed", result.Status, result.ErrorMessage)
			require.Equal(t, models.WorkItemStatusCompleted, f.reload(t, item.ID).Status)
			_, content := f.published(t, "1.0.0")
			require.Equal(t, original, content)
		})
	}
}
