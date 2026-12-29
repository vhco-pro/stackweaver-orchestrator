// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped to each
// fixture's organization.

//go:build integration

package vcsdispatch

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("schema: %v", err)
	}
	return db
}

func create(t *testing.T, db *gorm.DB, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
}

// tenant is an organization whose workspace, playbook, inventory and push-launched template track
// main of repo through its own connection.
type tenant struct {
	org       models.Organization
	conn      models.VCSConnection
	workspace models.Workspace
	playbook  models.AnsiblePlaybook
	inventory models.AnsibleInventory
	template  models.AnsibleJobTemplate
}

func newTenant(t *testing.T, db *gorm.DB, repo string) *tenant {
	t.Helper()
	sfx := uuid.NewString()[:8]
	f := &tenant{org: models.Organization{ID: uuid.New(), Name: "dispatch-" + sfx}}
	project := models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "dispatch-" + sfx}
	f.conn = models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub,
		InstallationID: "dispatch-" + sfx, AccountName: "acme",
	}
	f.workspace = models.Workspace{
		ProjectID: project.ID, Name: "ws-" + sfx, VCSConnectionID: &f.conn.ID, VCSRepository: repo, VCSBranch: "main",
		AutoQueueRuns: true, ExecutionMode: "remote", WorkingDirectory: "infra", FileTriggersEnabled: true,
	}
	f.playbook = models.AnsiblePlaybook{
		ID: uuid.New(), ProjectID: project.ID, Name: "site-" + sfx, VCSConnectionID: &f.conn.ID,
		VCSRepository: repo, VCSBranch: "main", PlaybookPath: "ansible/site.yml",
	}
	f.inventory = models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org.ID, Name: "hosts-" + sfx, Type: models.InventoryTypeVCS, VCSConnectionID: &f.conn.ID,
		VCSRepository: repo, VCSBranch: "main", InventoryPath: "hosts.yml",
	}
	plain := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, Name: "static-" + sfx}
	f.template = models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: project.ID, Name: "deploy-" + sfx, PlaybookID: f.playbook.ID, InventoryID: plain.ID,
		LaunchOnWebhook: true, AllowSimultaneous: true,
	}
	create(t, db, &f.org)
	t.Cleanup(func() {
		db.Delete(&models.WebhookEvent{}, "repository = ?", repo)
		db.Delete(&models.AnsibleJob{}, "project_id = ?", project.ID)
		db.Delete(&models.WorkItem{}, "organization_id = ?", f.org.ID)
		db.Delete(&models.AnsibleJobTemplate{}, "project_id = ?", project.ID)
		db.Unscoped().Delete(&models.Organization{}, "id = ?", f.org.ID)
	})
	create(t, db, models.NewHostedPool(f.org.ID), &project, &f.conn, &f.workspace, &f.playbook, &f.inventory, &plain, &f.template)
	return f
}

func newDispatcher(db *gorm.DB) *Dispatcher {
	jobs, playbooks := repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db)
	inventories, templates := repository.NewAnsibleInventoryRepository(db), repository.NewAnsibleJobTemplateRepository(db)
	items := coreansible.NewWorkItemService(db, nil)
	service := coreansible.NewJobService(jobs, playbooks, inventories, templates, repository.NewProjectRepository(db), nil)
	service.SetWorkItems(items)
	return &Dispatcher{
		Connections: repository.NewVCSConnectionRepository(db), Workspaces: repository.NewWorkspaceRepository(db),
		Runs: repository.NewRunRepository(db), Inventories: inventories, Playbooks: playbooks,
		Events: repository.NewWebhookEventRepository(db), WorkItems: items, Templates: templates, Jobs: service,
	}
}

// did is how much work exists for the tenant.
type did struct{ runs, snapshots, syncs, jobs int64 }

func (f *tenant) did(t *testing.T, db *gorm.DB) did {
	t.Helper()
	var d did
	for _, q := range []struct {
		into  *int64
		model any
		where string
		arg   any
	}{
		{&d.runs, &models.Run{}, "workspace_id = ?", f.workspace.ID},
		{&d.snapshots, &models.WorkItem{}, "playbook_id = ?", f.playbook.ID},
		{&d.syncs, &models.WorkItem{}, "inventory_id = ?", f.inventory.ID},
		{&d.jobs, &models.AnsibleJob{}, "template_id = ?", f.template.ID},
	} {
		if err := db.Model(q.model).Where(q.where, q.arg).Count(q.into).Error; err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (f *tenant) events(t *testing.T, db *gorm.DB) []models.WebhookEvent {
	t.Helper()
	var events []models.WebhookEvent
	if err := db.Where("organization_id = ?", f.org.ID).Order("created_at").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	return events
}

func push(repo, commit string, targets ...Target) PushChange {
	return PushChange{
		Targets: targets, Provider: models.VCSProviderGitHub, Repository: repo, Branch: "main", Commit: commit,
		Source: models.VCSChangeSourcePoll,
	}
}

// A push reaches only what its targets allow: everything through a plain one, workspaces through one
// whose checkpoint somebody else moved, and nothing through one that is already past the commit.
func TestPushFollowsItsTargets(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	full, workspaces, newer, untargeted := newTenant(t, db, repo), newTenant(t, db, repo), newTenant(t, db, repo), newTenant(t, db, repo)
	d := newDispatcher(db)

	reached, err := d.Push(t.Context(), push(repo, commitA,
		Target{Connection: full.conn},
		Target{Connection: workspaces.conn, WorkspacesOnly: true},
		Target{Connection: newer.conn, NewerCommit: commitB}))
	if err != nil {
		t.Fatalf("pushing: %v", err)
	}
	if len(reached.Workspaces) != 2 || reached.Playbooks != 1 || reached.Inventories != 1 {
		t.Errorf("reached %d workspaces, %d playbooks and %d inventories, want 2, 1 and 1", len(reached.Workspaces), reached.Playbooks, reached.Inventories)
	}
	for _, tt := range []struct {
		name    string
		tenant  *tenant
		want    did
		status  string
		message string
	}{
		{"every kind", full, did{1, 1, 1, 1}, "success", "1 playbook(s) and 1 inventory(ies) synced; 1 workspace(s) triggered: " + full.workspace.Name},
		{"workspaces only", workspaces, did{runs: 1}, "success", "1 workspace(s) triggered: " + workspaces.workspace.Name},
		{"newer commit", newer, did{}, "ignored", commitB},
	} {
		if got := tt.tenant.did(t, db); got != tt.want {
			t.Errorf("%s: did %+v, want %+v", tt.name, got, tt.want)
		}
		events := tt.tenant.events(t, db)
		if len(events) != 1 {
			t.Errorf("%s: %d events, want one", tt.name, len(events))
			continue
		}
		if e := events[0]; e.Status != tt.status || !strings.Contains(e.Message, tt.message) || e.Source != models.VCSChangeSourcePoll || e.ResponseCode != 0 {
			t.Errorf("%s: event %s %q from %s (%d), want %s %q from a poll", tt.name, e.Status, e.Message, e.Source, e.ResponseCode, tt.status, tt.message)
		}
	}
	if got := untargeted.did(t, db); got != (did{}) || len(untargeted.events(t, db)) != 0 {
		t.Errorf("an organization outside the targets got %+v", got)
	}

	// The same change again adds no run and no job.
	if _, err := d.Push(t.Context(), push(repo, commitA, Target{Connection: full.conn})); err != nil {
		t.Fatal(err)
	}
	if got := full.did(t, db); got.runs != 1 || got.jobs != 1 {
		t.Errorf("after a repeat: %+v, want one run and one job", got)
	}
}

// Resources that name another organization's connection are left alone (AC-10).
func TestPushSkipsResourcesOfAnotherOrganization(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	owner, other := newTenant(t, db, repo), newTenant(t, db, repo)
	for _, row := range []any{&other.workspace, &other.playbook, &other.inventory} {
		if err := db.Model(row).Update("vcs_connection_id", owner.conn.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newDispatcher(db).Push(t.Context(), push(repo, commitA, Target{Connection: owner.conn})); err != nil {
		t.Fatal(err)
	}
	if got := other.did(t, db); got != (did{}) {
		t.Errorf("the other organization's resources did %+v, want nothing", got)
	}
	if got := owner.did(t, db); got != (did{1, 1, 1, 1}) {
		t.Errorf("the owner's resources did %+v, want one of each", got)
	}
}

// A complete file list narrows a push to the workspaces whose paths it touches, and nothing else.
func TestPushAppliesPathRules(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	c := push(repo, commitA, Target{Connection: f.conn})
	c.Files = Files{Paths: []string{"ansible/roles/web.yml"}, Complete: true}
	if _, err := newDispatcher(db).Push(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if got := f.did(t, db); got != (did{snapshots: 1, syncs: 1, jobs: 1}) {
		t.Errorf("did %+v, want no run, and the playbook and the inventory refreshed", got)
	}
}

// A push launches a template with the template's own job type and diff mode, and the job waits for the
// capture the push requested, so it runs what was pushed (#1376, AC-10).
func TestPushLaunchesTheTemplateAsItIs(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	if err := db.Model(&f.template).Updates(map[string]any{"job_type": models.AnsibleJobTypeCheck, "diff_mode": true}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := newDispatcher(db).Push(t.Context(), push(repo, commitA, Target{Connection: f.conn})); err != nil {
		t.Fatal(err)
	}
	var job models.AnsibleJob
	if err := db.First(&job, "template_id = ?", f.template.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.JobType != models.AnsibleJobTypeCheck || !job.DiffMode {
		t.Errorf("the push started a %q job with diff mode %v, want a check job with diff mode", job.JobType, job.DiffMode)
	}
	var capture models.WorkItem
	if err := db.First(&capture, "playbook_id = ?", f.playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.PlaybookCaptureWorkItemID != capture.ID {
		t.Errorf("the job waits for capture %q, want %q, the push's own", job.PlaybookCaptureWorkItemID, capture.ID)
	}
}

// A GitHub change reaches what is stored under its repository's name in other capitals.
func TestPushMatchesGitHubNamesInAnyCapitals(t *testing.T) {
	db := testDB(t)
	repo := "Acme/Dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	d := newDispatcher(db)
	change := push(strings.ToLower(repo), commitA, Target{Connection: f.conn})
	if _, err := d.Push(t.Context(), change); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Delete(&models.WebhookEvent{}, "repository = ?", change.Repository) })
	if got := f.did(t, db); got != (did{1, 1, 1, 1}) {
		t.Errorf("did %+v, want one of each", got)
	}
	change.Provider, change.Commit = models.VCSProviderAzureDevOps, commitB
	if _, err := d.Push(t.Context(), change); err != nil {
		t.Fatal(err)
	}
	if got := f.did(t, db); got.runs != 1 {
		t.Errorf("%d runs, want 1: another provider's names are compared as they are", got.runs)
	}
}

func TestPushAdmitsRepositoryIdentityFilledAfterMatching(t *testing.T) {
	db := testDB(t)
	for _, tc := range []struct {
		name, filledID string
		wantRuns       int64
	}{
		{"same repository", "42", 1},
		{"different repository", "43", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := "acme/dispatch-" + uuid.NewString()[:8]
			f := newTenant(t, db, repo)
			dispatch := newDispatcher(db)
			dispatch.PushDecided = func() {
				require.NoError(t, db.Model(&f.workspace).UpdateColumn("vcs_repository_id", tc.filledID).Error)
			}
			change := push(repo, commitA, Target{Connection: f.conn, WorkspacesOnly: true})
			change.RepositoryID = "42"
			require.NoError(t, db.Model(&f.workspace).UpdateColumn("file_triggers_enabled", false).Error)
			_, err := dispatch.Push(t.Context(), change)
			require.NoError(t, err)
			require.Equal(t, tc.wantRuns, f.did(t, db).runs)
			if tc.wantRuns == 1 {
				var capture models.WorkItem
				require.NoError(t, db.Take(&capture, "organization_id = ? AND kind = ?", f.org.ID, models.WorkItemConfigurationSnapshot).Error)
				require.Equal(t, new(tc.filledID), capture.VCSRepositoryID)
			}
		})
	}
}

func TestPolledPushRetriesAfterWorkspaceProjectMove(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	pool := models.AgentPool{OrganizationID: f.org.ID, OrganizationScoped: true, Name: "move-poll-pool"}
	destination := models.Project{
		OrganizationID: f.org.ID, Name: "move-poll-destination", SettingsOverwritten: true,
		DefaultExecutionMode: "agent",
	}
	create(t, db, &pool)
	destination.DefaultAgentPoolID = &pool.ID
	create(t, db, &destination)
	t.Cleanup(func() {
		require.NoError(t, db.Model(&f.workspace).Update("project_id", f.workspace.ProjectID).Error)
	})
	require.NoError(t, db.Model(&f.workspace).Updates(map[string]any{
		"vcs_branch": "", "execution_mode": "", "vcs_repository_id": "42",
	}).Error)
	dispatch := newDispatcher(db)
	change := push(repo, commitA, Target{Connection: f.conn, WorkspacesOnly: true})
	change.RepositoryID = "42"
	change.Repository = repo + "-renamed"
	change.DefaultBranch = change.Branch
	change.Files = Files{Paths: []string{"infra/main.tf"}, Complete: true}
	move := db.Begin()
	require.NoError(t, move.Error)
	t.Cleanup(func() { move.Rollback() })
	workspaces := repository.NewWorkspaceRepository(move)
	require.NoError(t, workspaces.LockForProjectMove(f.workspace.ID))
	require.NoError(t, workspaces.MoveProject(f.workspace.ID, f.workspace.ProjectID, destination.ID))
	require.NoError(t, move.Model(&f.workspace).UpdateColumn("vcs_repository", change.Repository).Error)
	done := make(chan struct{})
	var pushErr error
	go func() {
		defer close(done)
		_, pushErr = dispatch.Push(t.Context(), change)
	}()
	dbtest.WaitUntilBlocked(t, db, dbtest.BackendPID(t, move), done)
	require.NoError(t, move.Commit().Error)
	<-done
	require.NoError(t, pushErr)
	var run models.Run
	require.NoError(t, db.Take(&run, "workspace_id = ?", f.workspace.ID).Error, "the polled push should queue after the move")
	require.Equal(t, &pool.ID, run.AgentPoolID)
	var capture models.WorkItem
	require.NoError(t, db.Take(&capture, "run_id = ? AND kind = ?", run.ID, models.WorkItemConfigurationSnapshot).Error)
	require.Equal(t, &destination.ID, capture.ProjectID)
	require.Equal(t, new("42"), capture.VCSRepositoryID)
}

func TestPushSkipsDeliveryWhenOrganizationWasRetiredAfterAttribution(t *testing.T) {
	db := testDB(t)
	repo := "acme/retained-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	if removed, err := repository.NewOrganizationRepository(db).Tombstone(f.org.ID, uuid.New()); err != nil || !removed {
		t.Fatalf("retaining the organization: %v, %v", removed, err)
	}
	d := newDispatcher(db)
	if _, err := d.Push(t.Context(), push(repo, commitA, Target{Connection: f.conn})); err != nil {
		t.Fatal(err)
	}
	if got := f.did(t, db); got != (did{}) {
		t.Errorf("push started work for a retained organization: %+v", got)
	}
	if got := f.events(t, db); len(got) != 0 {
		t.Errorf("push recorded %d events for a retained organization", len(got))
	}
}

func TestPolledPushRequestsItsCapture(t *testing.T) {
	db := testDB(t)
	repo := "acme/dispatch-" + uuid.NewString()[:8]
	f := newTenant(t, db, repo)
	change := push(repo, commitA, Target{Connection: f.conn, WorkspacesOnly: true})
	change.Files = Files{Paths: []string{"infra/main.tf"}, Complete: true}
	_, err := newDispatcher(db).Push(t.Context(), change)
	require.NoError(t, err)
	var run models.Run
	require.NoError(t, db.Take(&run, "workspace_id = ?", f.workspace.ID).Error)
	var capture models.WorkItem
	require.NoError(t, db.Take(&capture, "run_id = ? AND kind = ?", run.ID, models.WorkItemConfigurationSnapshot).Error,
		"the polled push should request its capture in the same transaction as the run")
	require.Equal(t, &f.workspace.ProjectID, capture.ProjectID)
	require.Equal(t, f.org.ID, capture.OrganizationID)
}
