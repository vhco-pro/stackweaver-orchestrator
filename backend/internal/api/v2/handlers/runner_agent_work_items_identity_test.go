// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
	"github.com/stretchr/testify/require"
)

func TestWorkItemHandoutFollowsRepositoryIdentity(t *testing.T) {
	f := setupCapture(t)
	const old, renamed = "old", "new"
	oldName, newName := "acme/"+old, "acme/"+renamed
	id := "42"
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/" + oldName:
			_, _ = fmt.Fprint(w, `{"id":43,"full_name":"acme/old"}`)
		case "/repos/" + newName:
			_, _ = fmt.Fprint(w, `{"id":42,"full_name":"acme/new"}`)
		case "/installation/repositories":
			_, _ = fmt.Fprint(w, `{"repositories":[{"id":42,"full_name":"acme/new"},{"id":43,"full_name":"acme/old"}]}`)
		default:
			f.githubAPI.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(rest.Close)
	f.githubManager.SetEndpoints(rest.URL, rest.URL)

	git := gitfixture.NewHTTPS(t)
	wrong, right := "wrong contents", "tracked contents"
	gitfixture.NewRepo(t, git.Root, oldName+".git").Commit(map[string]*string{"marker": &wrong})
	gitfixture.NewRepo(t, git.Root, newName+".git").Commit(map[string]*string{"marker": &right})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, []byte(git.CA), 0o600))

	ws := f.wsApp
	require.NoError(t, f.db.Model(ws).Updates(map[string]any{"vcs_repository": oldName, "vcs_repository_id": id}).Error)
	workspaces := repository.NewWorkspaceRepository(f.db)
	actor := uuid.New()
	removed, err := workspaces.Tombstone(ws.ID, actor)
	require.NoError(t, err)
	require.True(t, removed)
	require.NoError(t, workspaces.Restore(ws.ID, actor, repository.RestoreOptions{}))
	restored, err := workspaces.GetByID(ws.ID)
	require.NoError(t, err)
	require.Equal(t, &id, restored.VCSRepositoryID, "restoring the workspace keeps the tracked identity")
	cv := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	run := models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	require.NoError(t, repository.NewRunRepository(f.db).CreateRunCapture(t.Context(), &cv, &run, restored, nil))

	playbook := models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: ws.ProjectID, Name: "identity-manual-sync", VCSConnectionID: &f.connA.ID,
		VCSRepository: oldName, VCSRepositoryID: &id, VCSBranch: "main", PlaybookPath: "site.yml",
	}
	require.NoError(t, f.db.Create(&playbook).Error)
	t.Cleanup(func() {
		f.db.Delete(&models.WorkItem{}, "playbook_id = ?", playbook.ID)
		f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", playbook.ID)
		f.db.Delete(&models.WebhookEvent{}, "organization_id = ? AND repository = ?", f.org.ID, newName)
	})
	runner := &RunnerAgentHandler{db: f.db, vcsRegistry: f.handler.vcsRegistry, playbookRepo: repository.NewAnsiblePlaybookRepository(f.db)}
	runItem := &models.WorkItem{}
	require.NoError(t, f.db.Take(runItem, "run_id = ? AND kind = ?", run.ID, models.WorkItemConfigurationSnapshot).Error)
	require.Equal(t, &id, runItem.VCSRepositoryID, "the first capture after restore retains the repository ID")
	syncItem, err := f.handler.workItems.RequestPlaybookSnapshot(t.Context(), &playbook, "manual")
	require.NoError(t, err)

	for _, item := range []*models.WorkItem{runItem, syncItem} {
		t.Run(item.Kind, func(t *testing.T) {
			artifacts, err := runner.workItemArtifacts(t.Context(), item, &handoutGate{})
			require.NoError(t, err)
			require.NotNil(t, artifacts.Clone)
			u, err := url.Parse(artifacts.Clone.URL)
			require.NoError(t, err)
			require.Equal(t, "github.com", u.Host)
			dir := filepath.Join(t.TempDir(), "clone")
			// Route the handout's repository path to the Git fixture.
			cmd := exec.CommandContext(t.Context(), "git", "-c", "http.sslCAInfo="+ca, "clone", "-q", git.Address+u.EscapedPath(), dir)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, string(output))
			content, err := os.ReadFile(filepath.Join(dir, "marker"))
			require.NoError(t, err)
			require.Equal(t, right, string(content))
		})
	}
	for _, req := range git.Requests() {
		require.False(t, strings.HasPrefix(req.Path, "/"+oldName+".git/"), req.Path)
	}
}

func TestWorkItemHandoutMarksMissingRepository(t *testing.T) {
	f := setupCapture(t)
	var listingUnavailable, accessRestored atomic.Bool
	listingUnavailable.Store(true)
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/acme/old":
			if accessRestored.Load() {
				_, _ = fmt.Fprint(w, `{"id":42,"full_name":"acme/old"}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"id":43,"full_name":"acme/old"}`)
		case "/installation/repositories":
			if listingUnavailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = fmt.Fprint(w, `{"repositories":[{"id":43,"full_name":"acme/old"}]}`)
		default:
			f.githubAPI.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(rest.Close)
	f.githubManager.SetEndpoints(rest.URL, rest.URL)

	ws := f.wsApp
	require.NoError(t, f.db.Model(ws).Updates(map[string]any{"vcs_repository": "acme/old", "vcs_repository_id": "42"}).Error)
	cv := models.ConfigurationVersion{
		WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching,
		VCSRepository: ws.VCSRepository, VCSConnectionID: &f.connA.ID, VCSLinkGeneration: &ws.VCSLinkGeneration,
	}
	require.NoError(t, f.db.Create(&cv).Error)
	run := models.Run{WorkspaceID: ws.ID, ConfigurationVersionID: &cv.ID, Status: models.RunStatusPending}
	require.NoError(t, f.db.Create(&run).Error)
	item, err := f.handler.workItems.RequestConfigurationSnapshot(t.Context(), &run)
	require.NoError(t, err)
	runner := &RunnerAgentHandler{db: f.db, vcsRegistry: f.handler.vcsRegistry}

	_, err = runner.workItemArtifacts(t.Context(), item, &handoutGate{})
	require.ErrorContains(t, err, "status 503")
	var stored models.Workspace
	require.NoError(t, f.db.Take(&stored, "id = ?", ws.ID).Error)
	require.Nil(t, stored.VCSRepositoryStatus)

	listingUnavailable.Store(false)
	_, err = runner.workItemArtifacts(t.Context(), item, &handoutGate{})
	require.ErrorContains(t, err, "the tracked repository was not found on the VCS connection")
	require.NoError(t, f.db.Take(&stored, "id = ?", ws.ID).Error)
	require.Equal(t, new("repository-not-found"), stored.VCSRepositoryStatus)
	require.Equal(t, new("42"), stored.VCSRepositoryID)
	require.Equal(t, "acme/old", stored.VCSRepository)
	require.Nil(t, stored.VCSRepositoryCurrent)
	accessRestored.Store(true)
	_, err = runner.workItemArtifacts(t.Context(), item, &handoutGate{})
	require.NoError(t, err)
	require.NoError(t, f.db.Take(&stored, "id = ?", ws.ID).Error)
	require.Nil(t, stored.VCSRepositoryStatus)
}
