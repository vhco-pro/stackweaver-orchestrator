// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestGitHubCompletionReattachesVerifiedAccount(t *testing.T) {
	af := audittest.New(t)
	db, err := af.Open(af.CloneTemplate(), audittest.App)
	require.NoError(t, err)
	const secret = "reattach-webhook-fixture"
	t.Setenv("GITHUB_WEBHOOK_SECRET", secret)
	f := setupGitHubFlowWithDB(t, db, map[string][]int64{"code-owner": {111}})
	// Drop the fixture database with its audit chain intact.
	t.Cleanup(func() {
		require.NoError(t, db.Delete(&models.WebhookEvent{}, "organization_id = ?", f.org.ID).Error)
	})

	const account, oldName, newName, repositoryID = "gh-account-111", "gh-account-111/original", "gh-account-111/renamed", "42"
	var listingAvailable atomic.Bool
	var extraRepositoryGranted atomic.Bool
	f.gh.mux.HandleFunc("POST /app/installations/111/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":"ghs_reattach","expires_at":%q}`, time.Now().Add(time.Hour).Format(time.RFC3339))
	})
	f.gh.mux.HandleFunc("GET /installation/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_reattach" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		total := 3
		if extraRepositoryGranted.Load() {
			total = 4
		}
		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("Link", fmt.Sprintf("<http://%s/installation/repositories?page=2>; rel=\"next\"", r.Host))
			_, _ = fmt.Fprintf(w, `{"total_count":%d,"repositories":[{"id":90,"full_name":"gh-account-111/original"}]}`, total)
		case "2":
			if !listingAvailable.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Link", fmt.Sprintf("<http://%s/installation/repositories?page=3>; rel=\"next\"", r.Host))
			_, _ = fmt.Fprintf(w, `{"total_count":%d,"repositories":[{"id":91,"full_name":"gh-account-111/other"}]}`, total)
		case "3":
			if extraRepositoryGranted.Load() {
				_, _ = fmt.Fprint(w, `{"total_count":4,"repositories":[{"id":42,"full_name":"gh-account-111/renamed"},{"id":43,"full_name":"gh-account-111/newly-granted"}]}`)
			} else {
				_, _ = fmt.Fprint(w, `{"total_count":3,"repositories":[{"id":42,"full_name":"gh-account-111/renamed"}]}`)
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	f.gh.mux.HandleFunc("GET /repos/"+newName, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_reattach" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":42,"full_name":%q}`, newName)
	})
	// The old name now belongs to the other repository of the listing's first page.
	f.gh.mux.HandleFunc("GET /repos/"+oldName, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_reattach" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":90,"full_name":%q}`, oldName)
	})
	f.gh.mux.HandleFunc("GET /repos/"+account+"/newly-granted", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_reattach" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":43,"full_name":"gh-account-111/newly-granted"}`)
	})

	create := func(row any) {
		t.Helper()
		require.NoError(t, db.Create(row).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(row).Error) })
	}
	project := &models.Project{OrganizationID: f.org.ID, Name: "attach"}
	foreign := &models.Project{OrganizationID: f.otherOrg.ID, Name: "attach"}
	create(project)
	create(foreign)
	create(models.NewHostedPool(f.org.ID))
	provider := models.VCSProviderGitHub
	workspace := func(name string, project *models.Project, accountID, repoID *string) *models.Workspace {
		t.Helper()
		row := &models.Workspace{
			ProjectID: project.ID, Name: name, VCSRepository: oldName, VCSRepositoryID: repoID,
			VCSBranch: "main", AutoQueueRuns: true, ExecutionMode: "remote",
			VCSDetachedProvider: &provider, VCSDetachedAccountName: new(account), VCSDetachedAccountID: accountID,
		}
		create(row)
		return row
	}
	visible := workspace("visible", project, new("111"), new(repositoryID))
	unlisted := workspace("unlisted", project, new("111"), new("43"))
	wrongAccount := workspace("wrong-account", project, new("222"), new(repositoryID))
	token := workspace("token", project, nil, new(repositoryID))
	otherOrg := workspace("foreign", foreign, new("111"), new(repositoryID))
	credential := &models.GitCredential{
		OrganizationID: f.org.ID, Name: "attach", Kind: models.GitCredentialKindGitHubApp,
		VCSDetachedProvider: &provider, VCSDetachedAccountName: new(account), VCSDetachedAccountID: new("111"),
	}
	create(credential)
	playbook := &models.AnsiblePlaybook{
		ProjectID: project.ID, Name: "attach", VCSRepository: oldName, VCSRepositoryID: new(repositoryID),
		VCSDetachedProvider: &provider, VCSDetachedAccountName: new(account), VCSDetachedAccountID: new("111"),
		VCSBranch: "main", PlaybookPath: "site.yml",
	}
	create(playbook)
	inventory := &models.AnsibleInventory{
		OrganizationID: f.org.ID, Name: "attach", Type: models.InventoryTypeVCS, VCSRepository: oldName, VCSRepositoryID: new(repositoryID),
		VCSDetachedProvider: &provider, VCSDetachedAccountName: new(account), VCSDetachedAccountID: new("111"),
		VCSBranch: "main", InventoryPath: "hosts.yml",
	}
	create(inventory)
	module := &models.Module{
		OrganizationID: f.org.ID, Name: "attach", Provider: "test", VCSRepository: oldName, VCSRepositoryID: new(repositoryID),
		VCSDetachedProvider: &provider, VCSDetachedAccountName: new(account), VCSDetachedAccountID: new("111"),
	}
	create(module)

	tokens := NewVCSConnectionHandlerV2(f.handler.vcsConnectionRepo, f.handler.orgRepo, f.handler.authService, f.handler.vcsRegistry, f.handler.rbacService)
	f.router.POST("/organizations/:name/vcs-connections", tokens.Create)
	rec := authzRequest(t, f.router, http.MethodPost, "/organizations/"+f.org.Name+"/vcs-connections", f.owner.ID,
		map[string]any{"data": map[string]any{
			"type": "vcs-connections", "attributes": map[string]any{
				"provider": "github", "access_token": "fixture-pat", "account_name": account, "account_type": "organization",
			},
		}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	rows := f.connections(t)
	require.Len(t, rows, 1)
	require.Nil(t, rows[0].AccountID)
	require.Nil(t, rows[0].ReattachPendingAt)
	require.NoError(t, db.First(visible, "id = ?", visible.ID).Error)
	require.Nil(t, visible.VCSConnectionID)
	require.NoError(t, db.Delete(&rows[0]).Error)

	complete := func(pending bool) *models.VCSConnection {
		t.Helper()
		rec := f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID))
		require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
		rows := f.connections(t)
		require.Len(t, rows, 1)
		var reply struct {
			Data struct {
				Attributes VCSConnectionAckWithTypeAttributes
			}
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &reply))
		require.Equal(t, pending, reply.Data.Attributes.ReattachPending)
		outcome := reply.Data.Attributes.LastReattach
		if pending {
			require.Nil(t, outcome)
			require.Nil(t, rows[0].LastReattach)
			require.NotNil(t, rows[0].ReattachPendingAt)
			return &rows[0]
		}
		require.NotNil(t, outcome)
		require.Equal(t, models.VCSReattachCount{Attached: 1, NotAttached: 1}, outcome.Counts["workspaces"])
		for _, kind := range []string{"ansible_playbooks", "ansible_inventories", "modules", "git_credentials"} {
			require.Equal(t, models.VCSReattachCount{Attached: 1}, outcome.Counts[kind])
		}
		return &rows[0]
	}
	pending := complete(true)
	require.NoError(t, db.First(visible, "id = ?", visible.ID).Error)
	require.Nil(t, visible.VCSConnectionID)
	listingAvailable.Store(true)
	connection := complete(false)
	require.Equal(t, pending.ID, connection.ID)
	require.NoError(t, db.First(visible, "id = ?", visible.ID).Error)
	require.Equal(t, &connection.ID, visible.VCSConnectionID)
	require.Equal(t, new(newName), visible.VCSRepositoryCurrent)
	require.Equal(t, oldName, visible.VCSRepository)
	require.Nil(t, visible.VCSDetachedAccountID)
	require.NoError(t, db.First(credential, "id = ?", credential.ID).Error)
	require.Equal(t, &connection.ID, credential.VCSConnectionID)
	require.Nil(t, credential.VCSDetachedAccountID)
	for _, detached := range []*models.Workspace{unlisted, wrongAccount, token, otherOrg} {
		require.NoError(t, db.First(detached, "id = ?", detached.ID).Error)
		require.Nil(t, detached.VCSConnectionID)
	}
	var events, audits int64
	require.NoError(t, db.Model(&models.WebhookEvent{}).Where("organization_id = ? AND event_type = 'reattached'", f.org.ID).Count(&events).Error)
	require.NoError(t, db.Model(&models.AuditLog{}).Where("organization_id = ? AND action = 'vcs_connection.reattach'", f.org.ID).Count(&audits).Error)
	require.EqualValues(t, 1, events)
	require.EqualValues(t, 1, audits)

	f.router.GET("/organizations/:name/vcs-connections", tokens.List)
	list := authzRequest(t, f.router, http.MethodGet, "/organizations/"+f.org.Name+"/vcs-connections?include-resource-count=true", f.owner.ID, nil)
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	var roster struct {
		Data []struct {
			ID         string
			Attributes struct {
				ResourceCount *int64                     `json:"resource-count"`
				LastReattach  *models.VCSReattachOutcome `json:"last-reattach"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(list.Body.Bytes(), &roster))
	require.Len(t, roster.Data, 1)
	require.Equal(t, connection.ID.String(), roster.Data[0].ID)
	require.NotNil(t, roster.Data[0].Attributes.LastReattach)
	require.NotNil(t, roster.Data[0].Attributes.ResourceCount)
	require.EqualValues(t, 5, *roster.Data[0].Attributes.ResourceCount)

	capture := &captureFixture{
		installationWebhookFixture: &installationWebhookFixture{db: db, handler: f.handler, secret: secret},
		repo:                       newName, instA: 111,
	}
	pushHandler(capture.installationWebhookFixture)
	t.Cleanup(func() {
		runIDs := db.Model(&models.Run{}).Select("id").Where("workspace_id = ?", visible.ID)
		require.NoError(t, db.Delete(&models.WorkItem{}, "run_id IN (?) OR playbook_id = ? OR inventory_id = ?", runIDs, playbook.ID, inventory.ID).Error)
		require.NoError(t, db.Delete(&models.Run{}, "workspace_id = ?", visible.ID).Error)
		require.NoError(t, db.Delete(&models.ConfigurationVersion{}, "workspace_id = ?", visible.ID).Error)
	})
	body := capture.githubPush(captureNext)
	body["repository"] = map[string]any{"id": 42, "full_name": newName, "default_branch": "main"}
	deliverIdentityWebhook(t, capture, "github", body)
	var runs int64
	require.NoError(t, db.Model(&models.Run{}).Where("workspace_id = ?", visible.ID).Count(&runs).Error)
	require.EqualValues(t, 1, runs)
	var syncs []models.WorkItem
	require.NoError(t, db.Where("playbook_id = ? OR inventory_id = ?", playbook.ID, inventory.ID).Find(&syncs).Error)
	require.Len(t, syncs, 2)

	require.NoError(t, db.Model(connection).UpdateColumn("identity_check_after", time.Now().Add(time.Hour)).Error)
	listingAvailable.Store(false)
	reconnect := f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID))
	require.Equal(t, http.StatusOK, reconnect.Code, reconnect.Body.String())
	var retry models.VCSConnection
	require.NoError(t, db.Take(&retry, "id = ?", connection.ID).Error)
	require.NotNil(t, retry.ReattachPendingAt)
	require.Nil(t, retry.IdentityCheckAfter, "a failed reconnect attempt must be due for background retry")

	listingAvailable.Store(true)
	extraRepositoryGranted.Store(true)
	reconnect = f.complete(t, f.owner.ID, "111", "code-owner", f.authorizationState(t, "111", f.owner.ID))
	require.Equal(t, http.StatusOK, reconnect.Code, reconnect.Body.String())
	require.NoError(t, db.Take(unlisted, "id = ?", unlisted.ID).Error)
	require.Equal(t, &connection.ID, unlisted.VCSConnectionID, "reconnecting must attach the newly granted repository")
	var reconnected models.VCSConnection
	require.NoError(t, db.Take(&reconnected, "id = ?", connection.ID).Error)
	require.Nil(t, reconnected.ReattachPendingAt)
	require.NotNil(t, reconnected.LastReattach)
	require.Equal(t, models.VCSReattachCount{Attached: 1}, reconnected.LastReattach.Counts["workspaces"])
	require.NoError(t, db.Model(&models.WebhookEvent{}).Where("organization_id = ? AND event_type = 'reattached'", f.org.ID).Count(&events).Error)
	require.EqualValues(t, 2, events)
	require.NoError(t, db.Model(&models.AuditLog{}).Where("organization_id = ? AND action = 'vcs_connection.reattach'", f.org.ID).Count(&audits).Error)
	require.EqualValues(t, 2, audits)
}
