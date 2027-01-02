// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package vcsdispatch

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// postedStatus is a commit status GitHub received.
type postedStatus struct {
	commit    string
	State     string `json:"state"`
	Context   string `json:"context"`
	TargetURL string `json:"target_url"`
}

// githubStatuses is a GitHub that accepts commit statuses and hands them to the test.
func githubStatuses(t *testing.T) (*vcs.GitHubStatusService, <-chan postedStatus) {
	t.Helper()
	posted := make(chan postedStatus, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /repos/{owner}/{repo}/statuses/{sha}", func(w http.ResponseWriter, r *http.Request) {
		s := postedStatus{commit: r.PathValue("sha")}
		_ = json.NewDecoder(r.Body).Decode(&s)
		posted <- s
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprint(w, `{}`)
	})
	return vcs.NewGitHubStatusService(githubApp(t, mux).GetService()), posted
}

// githubApp is an enabled App whose GitHub is mux, which also grants installation tokens.
func githubApp(t *testing.T, mux *http.ServeMux) *vcs.GitHubAppManager {
	t.Helper()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":"ghs","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_NAME", "stackweaver-dispatch-test")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})))
	t.Setenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
	manager, err := vcs.NewGitHubAppManager()
	if err != nil || !manager.IsEnabled() {
		t.Fatalf("configuring the GitHub App: %v", err)
	}
	manager.SetEndpoints(server.URL, server.URL)
	return manager
}

// A polled pull request plans once at its head in the workspaces of the targeted connection, with a
// pending check that links to the run through the dispatcher's own URL (AC-04).
func TestPullRequestPlansAtItsHead(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f, other := newTenant(t, db, repo), newTenant(t, db, repo)
	for _, ws := range []*models.Workspace{&f.workspace, &other.workspace} {
		if err := db.Model(ws).Update("speculative_enabled", true).Error; err != nil {
			t.Fatal(err)
		}
	}
	d := newDispatcher(db)
	statuses, posted := githubStatuses(t)
	d.GitHubStatus = statuses
	d.TargetURL = func(ws *models.Workspace, runID string) string {
		return "https://sw.example.test/" + ws.Project.Organization.Name + "/" + runID
	}
	change := PullRequestChange{
		Targets: []Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: repo,
		BaseBranch: "main", HeadBranch: "feature", HeadCommit: commitA, Number: 7, FetchRef: "refs/pull/7/head",
		Files:  func(context.Context) Files { return Files{Paths: []string{"infra/main.tf"}, Complete: true} },
		Source: models.VCSChangeSourcePoll,
	}
	for range 2 {
		if reached, ignored, err := d.PullRequest(t.Context(), change); err != nil || ignored != "" || len(reached.Workspaces) != 1 {
			t.Fatalf("reached %d workspaces, ignored %q, error %v; want one workspace", len(reached.Workspaces), ignored, err)
		}
	}
	var runs []models.Run
	if err := db.Preload("ConfigurationVersion").Where("workspace_id = ?", f.workspace.ID).Find(&runs).Error; err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].Operation != models.RunOperationPlanOnly {
		t.Fatalf("runs = %+v, want one speculative plan", runs)
	}
	if cv := runs[0].ConfigurationVersion; cv == nil || cv.CommitHash != commitA || cv.FetchRef != "refs/pull/7/head" || cv.PRNumber != 7 || !cv.Speculative {
		t.Errorf("configuration version = %+v, want the head of pull request 7", cv)
	}
	if got := other.did(t, db); got != (did{}) {
		t.Errorf("another organization's workspace did %+v, want nothing", got)
	}
	select {
	case s := <-posted:
		if s.commit != commitA || s.State != "pending" || s.Context != "terraform-plan/"+f.workspace.Name || s.TargetURL != "https://sw.example.test/"+f.org.Name+"/"+runs[0].ID {
			t.Errorf("status = %+v", s)
		}
	case <-time.After(10 * time.Second):
		t.Error("no pending status was posted")
	}
	for _, e := range f.events(t, db) {
		if e.Status != "success" || e.Source != models.VCSChangeSourcePoll {
			t.Errorf("event %s %q from %s, want a polled success", e.Status, e.Message, e.Source)
		}
	}
}

// A pull request run that is refused when it is created posts no pending check: one that arrived after
// the failure would hide it, and nothing would post the failure again.
func TestPullRequestPostsNoPendingStatusForARefusedRun(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	pool := models.AgentPool{OrganizationID: f.org.ID, Name: "offering"}
	create(t, db, &pool)
	binding := models.IdentityBinding{
		OrganizationID: f.org.ID, AgentPoolID: pool.ID, Name: "deploy",
		Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "sw-deploy",
	}
	create(t, db, &binding)
	d := newDispatcher(db)
	statuses, posted := githubStatuses(t)
	d.GitHubStatus = statuses
	deliver := func(commit string, bindingID *uuid.UUID, want models.RunStatus) {
		t.Helper()
		if err := db.Model(&f.workspace).Updates(map[string]any{"speculative_enabled": true, "identity_binding_id": bindingID}).Error; err != nil {
			t.Fatal(err)
		}
		reached, ignored, err := d.PullRequest(t.Context(), PullRequestChange{
			Targets: []Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: repo,
			BaseBranch: "main", HeadBranch: "feature", HeadCommit: commit, Number: 7, FetchRef: "refs/pull/7/head",
			Files:  func(context.Context) Files { return Files{Paths: []string{"infra/main.tf"}, Complete: true} },
			Source: models.VCSChangeSourcePoll,
		})
		if err != nil || ignored != "" || len(reached.Workspaces) != 1 {
			t.Fatalf("reached %d workspaces, ignored %q, error %v; want one workspace", len(reached.Workspaces), ignored, err)
		}
		var run models.Run
		if err := db.Joins("ConfigurationVersion").Take(&run, `runs.workspace_id = ? AND "ConfigurationVersion".commit_hash = ?`, f.workspace.ID, commit).Error; err != nil {
			t.Fatal(err)
		}
		if run.Status != want {
			t.Fatalf("run at %s = %s %q, want %s", commit, run.Status, run.ErrorMessage, want)
		}
	}
	deliver(commitA, &binding.ID, models.RunStatusErrored)
	select {
	case s := <-posted:
		t.Errorf("status = %+v, want none for the refused run", s)
	case <-time.After(time.Second):
	}
	deliver(commitB, nil, models.RunStatusPending)
	select {
	case s := <-posted:
		if s.commit != commitB || s.State != "pending" {
			t.Errorf("status = %+v, want the waiting run's", s)
		}
	case <-time.After(10 * time.Second):
		t.Error("no pending status was posted for the run that waits")
	}
}

func TestPullRequestSaysWhyItPlannedNothing(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := newDispatcher(db)
	change := func(files Files) PullRequestChange {
		return PullRequestChange{
			Targets: []Target{{Connection: f.conn}}, Provider: models.VCSProviderGitHub, Repository: repo,
			BaseBranch: "main", HeadBranch: "feature", HeadCommit: commitA, Number: 7,
			Files: func(context.Context) Files { return files }, Source: models.VCSChangeSourceWebhook,
		}
	}
	expect := func(c PullRequestChange, want string) {
		t.Helper()
		_, ignored, err := d.PullRequest(t.Context(), c)
		if err != nil || ignored != want {
			t.Errorf("ignored = %q (%v), want %q", ignored, err, want)
		}
	}
	if err := db.Model(&f.workspace).Update("speculative_enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	expect(change(Files{}), "No workspaces with speculative plans enabled")
	if err := db.Model(&f.workspace).Update("speculative_enabled", true).Error; err != nil {
		t.Fatal(err)
	}
	expect(change(Files{Paths: []string{"docs/a.md"}, Complete: true}), "No workspace with speculative plans enabled matches the changed files")
	untracked := change(Files{})
	untracked.BaseBranch = "release"
	expect(untracked, "No workspaces with speculative plans enabled")
	if got := f.did(t, db); got != (did{}) {
		t.Errorf("did %+v, want nothing", got)
	}
	if events := f.events(t, db); len(events) != 3 || events[0].Status != "ignored" {
		t.Errorf("%d events, want 3 ignored", len(events))
	}
}

func TestRetargetDoesNotCancelPlansUsingThePreviousProject(t *testing.T) {
	t.Run("repository link changed", func(t *testing.T) { retargetAfterMove(t, false) })
	t.Run("limited connection", func(t *testing.T) { retargetAfterMove(t, true) })
}

func retargetAfterMove(t *testing.T, limited bool) {
	db := testDB(t)
	repo := "acme/retarget-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	destination := models.Project{OrganizationID: f.org.ID, Name: "move-retarget"}
	create(t, db, &destination)
	workspaces := repository.NewWorkspaceRepository(db)
	t.Cleanup(func() {
		require.NoError(t, workspaces.MoveProject(f.workspace.ID, destination.ID, f.workspace.ProjectID))
	})
	readDB := testDB(t)
	var once sync.Once
	var newRun models.Run
	require.NoError(t, readDB.Callback().Query().After("gorm:after_query").Register("move_before_canceling_retargeted_plans", func(tx *gorm.DB) {
		if tx.Statement.Table != "workspaces" {
			return
		}
		once.Do(func() {
			err := db.WithContext(t.Context()).Transaction(func(tx *gorm.DB) error {
				repo := repository.NewWorkspaceRepository(tx)
				if err := repo.LockForProjectMove(f.workspace.ID); err != nil {
					return err
				}
				if err := repo.MoveProject(f.workspace.ID, f.workspace.ProjectID, destination.ID); err != nil {
					return err
				}
				if !limited {
					branch := "new-base"
					_, _, err := repo.UpdateVCSLink(t.Context(), f.workspace.ID, repository.WorkspaceVCSUpdate{Branch: &branch})
					return err
				}
				return nil
			})
			if err != nil {
				t.Error(err)
				return
			}
			cv := &models.ConfigurationVersion{
				WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusFetching, CommitHash: commitA,
				Speculative: true, PRNumber: 7,
			}
			current, err := workspaces.GetByID(f.workspace.ID)
			if err != nil {
				t.Error(err)
				return
			}
			newRun = models.Run{WorkspaceID: current.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
			if err := repository.NewRunRepository(db).CreateRunCapture(t.Context(), cv, &newRun, current, nil); err != nil {
				t.Error(err)
			}
			if limited {
				require.NoError(t, db.Model(&f.conn).UpdateColumn("organization_scoped", false).Error)
				require.NoError(t, db.Exec("INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?)", f.conn.ID, f.workspace.ProjectID).Error)
			}
		})
	}))
	d := newDispatcher(db)
	d.Workspaces = repository.NewWorkspaceRepository(readDB)
	change := PullRequestChange{
		Targets: TargetsOf([]models.VCSConnection{f.conn}), Repository: repo, Provider: models.VCSProviderGitHub, Number: 7,
	}
	canceled, err := d.cancelPullRequestPlans(t.Context(), change, "new-base", newByOrganization(change.Targets))
	require.NoError(t, err)
	require.NotEmpty(t, newRun.ID)
	require.False(t, canceled)
	var stored models.Run
	require.NoError(t, db.Take(&stored, "id = ?", newRun.ID).Error)
	require.Equal(t, models.RunStatusPending, stored.Status)
}

// A closed pull request cancels the plans of the repository the delivery names by ID: also under a new
// name, and never those of a workspace that follows another repository which had the name before.
func TestClosedPullRequestFollowsTheRepositoryID(t *testing.T) {
	for name, tc := range map[string]struct {
		renamed    bool
		deliveryID string
		want       models.RunStatus
	}{
		"renamed repository":                {true, "42", models.RunStatusCancelled},
		"another repository under the name": {false, "99", models.RunStatusPending},
	} {
		t.Run(name, func(t *testing.T) {
			db := testDB(t)
			repo := "acme/closed-" + uuid.NewString()[:8]
			f := newTenant(t, db, repo)
			require.NoError(t, db.Model(&f.workspace).UpdateColumn("vcs_repository_id", "42").Error)
			workspace, err := repository.NewWorkspaceRepository(db).GetByID(f.workspace.ID)
			require.NoError(t, err)
			run := models.Run{WorkspaceID: workspace.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
			require.NoError(t, repository.NewRunRepository(db).CreateRunCapture(t.Context(), &models.ConfigurationVersion{
				WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusFetching, CommitHash: commitA, Speculative: true, PRNumber: 7,
			}, &run, workspace, nil))

			delivered := repo
			if tc.renamed {
				delivered += "-renamed"
				t.Cleanup(func() { db.Delete(&models.WebhookEvent{}, "repository = ?", delivered) })
			}
			require.NoError(t, newDispatcher(db).CancelPullRequestPlans(t.Context(), PullRequestChange{
				Targets: TargetsOf([]models.VCSConnection{f.conn}), Provider: models.VCSProviderGitHub,
				Repository: delivered, RepositoryID: tc.deliveryID, Number: 7, Source: models.VCSChangeSourceWebhook,
			}))
			var stored models.Run
			require.NoError(t, db.Take(&stored, "id = ?", run.ID).Error)
			require.Equal(t, tc.want, stored.Status)
		})
	}
}
