// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Admission of an attempt at its first job token against its customer pool's policy (#1276, D1 to
// D3; AC-01, AC-02, AC-03, AC-06; Ansible jobs #1377): a revoked pool refuses a new run, Ansible job,
// file sync or dynamic source sync attempt and settles it failed with a message naming the setting
// that chose the pool, an admitted attempt keeps its token, and hosted capacity is not checked.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// poolName reads a pool's name.
func (f *workItemRunnerFixture) poolName(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var p models.AgentPool
	if err := f.db.Select("name").First(&p, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return p.Name
}

func (f *workItemRunnerFixture) projectName(t *testing.T) string {
	t.Helper()
	var p models.Project
	if err := f.db.Select("name").First(&p, "id = ?", f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	return p.Name
}

// allowProject lets project A use pool A, the grant each case then removes.
func (f *workItemRunnerFixture) allowProject(t *testing.T) {
	t.Helper()
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?) ON CONFLICT DO NOTHING", f.poolA, f.projectA).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *workItemRunnerFixture) revokeProject(t *testing.T) {
	t.Helper()
	if err := f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, f.projectA).Error; err != nil {
		t.Fatal(err)
	}
}

// selectPool makes pool A the effective pool of a fresh workspace of project A through the setting
// source names, and returns the workspace. The project and organization defaults are reset when the
// test ends.
func (f *workItemRunnerFixture) poolWorkspace(t *testing.T, source string) *models.Workspace {
	t.Helper()
	ws := &models.Workspace{ProjectID: f.projectA, Name: "admit-ws-" + uuid.NewString()[:8]}
	switch source {
	case models.AgentPoolSourceWorkspace:
		ws.ExecutionMode, ws.AgentPoolID = "agent", &f.poolA
	case models.AgentPoolSourceProjectDefault:
		f.setDefault(t, &models.Project{}, f.projectA)
	case models.AgentPoolSourceOrganizationDefault:
		f.setDefault(t, &models.Organization{}, f.orgA)
	default:
		t.Fatalf("unknown source %q", source)
	}
	if err := f.db.Create(ws).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{}) })
	return ws
}

// setDefault makes pool A the agent-mode default of the project or organization row id.
func (f *workItemRunnerFixture) setDefault(t *testing.T, model any, id uuid.UUID) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).Updates(map[string]any{"default_execution_mode": "agent", "default_agent_pool_id": f.poolA}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(model).Where("id = ?", id).Updates(map[string]any{"default_execution_mode": "remote", "default_agent_pool_id": nil})
	})
}

// claimedRun creates a plan-and-apply run of ws through RunRepository.Create, the path every run
// creation site (the runs API, VCS webhooks, run triggers) takes, checks the pool and source it
// recorded, and claims its plan as a1 through the start route.
func (f *workItemRunnerFixture) claimedRun(t *testing.T, ws *models.Workspace, wantSource string) *models.Run {
	t.Helper()
	run := &models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply}
	if err := repository.NewRunRepository(f.db).Create(run); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("kind = ? AND name LIKE ?", models.APIKeyKindJob, fmt.Sprintf("job tofu_run %s attempt %%", run.ID)).Delete(&models.APIKey{})
		f.db.Where("run_id = ?", run.ID).Delete(&models.TaskStage{})
		f.db.Where("id = ?", run.ID).Delete(&models.Run{})
	})
	stored := f.reloadRun(t, run.ID)
	if stored.AgentPoolID == nil || *stored.AgentPoolID != f.poolA || stored.AgentPoolSource == nil || *stored.AgentPoolSource != wantSource {
		t.Fatalf("created run on %v from %v, want pool A from %q", stored.AgentPoolID, stored.AgentPoolSource, wantSource)
	}
	f.startA1(t, run.ID)
	return run
}

// tokenRefusal requests the first token of id as a1 and returns the 403 job-terminal detail.
func (f *workItemRunnerFixture) tokenRefusal(t *testing.T, id string) string {
	t.Helper()
	rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+id+"/token", nil)
	var doc struct {
		Errors []struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	if rec.Code != http.StatusForbidden || len(doc.Errors) == 0 || doc.Errors[0].Code != runnercontract.ErrorCodeJobTerminal {
		t.Fatalf("token of %s = %d %s, want 403 %s", id, rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobTerminal)
	}
	return doc.Errors[0].Detail
}

// wantRunnerFreed asserts a1 holds no active work and reads online again.
func (f *workItemRunnerFixture) wantRunnerFreed(t *testing.T) {
	t.Helper()
	var r models.Runner
	if err := f.db.First(&r, "id = ?", f.runnerA1.ID).Error; err != nil {
		t.Fatal(err)
	}
	if r.Status != models.RunnerStatusOnline {
		t.Errorf("runner status = %s, want online", r.Status)
	}
}

func (f *workItemRunnerFixture) markBusy(t *testing.T) {
	t.Helper()
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("status", models.RunnerStatusBusy).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *workItemRunnerFixture) reloadRun(t *testing.T, id string) models.Run {
	t.Helper()
	var run models.Run
	if err := f.db.First(&run, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return run
}

// A run whose customer pool no longer allows its workspace is refused at its first token for each
// setting that can choose the pool, and for an organization-wide pool that excludes it; the refusal
// is settled: the run is errored with the message, no token or decision exists and the launcher is
// free (AC-01).
func TestPoolAdmission_RunRefusedForEachSource(t *testing.T) {
	cases := []struct {
		name, source string
		exclude      bool
		noSource     bool
		remedy       func(project string) string
	}{
		{name: "workspace", source: models.AgentPoolSourceWorkspace, remedy: func(string) string {
			return "Allow the workspace or its project on the pool, or change the workspace's agent pool."
		}},
		{name: "project default", source: models.AgentPoolSourceProjectDefault, remedy: func(p string) string {
			return fmt.Sprintf("Allow the workspace or its project on the pool, change the default agent pool of project %q, or set the workspace's own execution mode.", p)
		}},
		{name: "organization default", source: models.AgentPoolSourceOrganizationDefault, remedy: func(string) string {
			return "Allow the workspace or its project on the pool, change the organization's default agent pool, or set the workspace's own execution mode."
		}},
		{name: "exclusion without a source", source: models.AgentPoolSourceWorkspace, exclude: true, noSource: true, remedy: func(string) string {
			return "Remove the workspace from the pool's excluded workspaces, or change the setting that selects the pool."
		}},
		{name: "no source", source: models.AgentPoolSourceWorkspace, noSource: true, remedy: func(string) string {
			return "Allow it on the pool, or change the setting that selects the pool."
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.allowProject(t)
			if tc.exclude {
				if err := f.db.Model(&models.AgentPool{}).Where("id = ?", f.poolA).Update("organization_scoped", true).Error; err != nil {
					t.Fatal(err)
				}
			}
			ws := f.poolWorkspace(t, tc.source)
			run := f.claimedRun(t, ws, tc.source)
			f.markBusy(t)
			if tc.noSource {
				// A run queued before the feature recorded no source (AC-08).
				if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("agent_pool_source", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			if tc.exclude {
				if err := f.db.Exec("INSERT INTO agent_pool_excluded_workspaces (agent_pool_id, workspace_id) VALUES (?, ?)", f.poolA, ws.ID).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Exec("DELETE FROM agent_pool_excluded_workspaces WHERE agent_pool_id = ?", f.poolA) })
			} else {
				f.revokeProject(t)
			}
			want := fmt.Sprintf("Agent pool %q no longer allows workspace %q. %s", f.poolName(t, f.poolA), ws.Name, tc.remedy(f.projectName(t)))
			if got := f.tokenRefusal(t, run.ID); got != want {
				t.Errorf("detail = %q\nwant     %q", got, want)
			}
			if n := f.jobTokenRows(t, models.JobTypeTofuRun, run.ID); n != 0 {
				t.Errorf("a refused run holds %d job tokens", n)
			}
			got := f.reloadRun(t, run.ID)
			if got.Status != models.RunStatusErrored || got.ErrorMessage != want {
				t.Errorf("run = %s %q, want errored with the message", got.Status, got.ErrorMessage)
			}
			if got.Placement.IdentityAttempt != 0 || got.Placement.Identity != nil {
				t.Errorf("a refused run recorded a decision: %+v", got.Placement)
			}
			if !tc.noSource && (got.AgentPoolSource == nil || *got.AgentPoolSource != tc.source) {
				t.Errorf("agent_pool_source = %v, want %s", got.AgentPoolSource, tc.source)
			}
			f.wantRunnerFreed(t)
			// A second request for the refused attempt finds no active claim.
			if detail := f.tokenRefusal(t, run.ID); detail != "the job has no active claim" {
				t.Errorf("a repeated token request = %q", detail)
			}
		})
	}
}

// A file sync whose pool no longer lets its project use it is refused and settled with the message
// naming the binding's level, whatever level chose the binding (AC-02).
func TestPoolAdmission_FileSyncRefusedForEachBindingLevel(t *testing.T) {
	for _, level := range []string{models.AgentPoolSourceInventoryBinding, models.AgentPoolSourceProjectBinding, models.AgentPoolSourceOrgBinding} {
		t.Run(level, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.kubernetesRunners(t)
			b := f.binding(t, f.poolA, "files")
			inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
			setting := ""
			switch level {
			case models.AgentPoolSourceInventoryBinding:
				if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("identity_binding_id", b.ID).Error; err != nil {
					t.Fatal(err)
				}
				setting = fmt.Sprintf("inventory %q", inv.Name)
			case models.AgentPoolSourceProjectBinding:
				f.selectOnProject(t, b.ID)
				setting = fmt.Sprintf("project %q", f.projectName(t))
			case models.AgentPoolSourceOrgBinding:
				if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("identity_binding_id", b.ID).Error; err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).Update("identity_binding_id", nil) })
				setting = "the organization"
			}
			item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
			if err != nil {
				t.Fatal(err)
			}
			if item.AgentPoolSource == nil || *item.AgentPoolSource != level {
				t.Fatalf("file sync source = %v, want %s", item.AgentPoolSource, level)
			}
			f.startA1(t, item.ID)
			f.revokeProject(t)
			want := fmt.Sprintf("Agent pool %q no longer allows the project %q of inventory %q. Allow the project on the pool, or change the identity binding of %s.",
				f.poolName(t, f.poolA), f.projectName(t), inv.Name, setting)
			if got := f.tokenRefusal(t, item.ID); got != want {
				t.Errorf("detail = %q\nwant     %q", got, want)
			}
			f.wantWorkItemSettled(t, item.ID, want)
			var stored models.AnsibleInventory
			if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.LastSyncError != want {
				t.Errorf("inventory last_sync_error = %q, want the message", stored.LastSyncError)
			}
		})
	}
}

// wantWorkItemSettled asserts a refused work item is failed with msg and holds no token or decision.
func (f *workItemRunnerFixture) wantWorkItemSettled(t *testing.T, id, msg string) {
	t.Helper()
	got := f.reload(t, id)
	if got.Status != models.WorkItemStatusFailed || got.ErrorMessage != msg {
		t.Errorf("work item = %s %q, want failed with the message", got.Status, got.ErrorMessage)
	}
	if got.Placement.IdentityAttempt != 0 || got.Placement.Identity != nil {
		t.Errorf("a refused work item recorded a decision: %+v", got.Placement)
	}
	if n := f.jobTokenRows(t, models.JobTypeWorkItem, id); n != 0 {
		t.Errorf("a refused work item holds %d job tokens", n)
	}
	if got.InventoryID != nil {
		var history models.AnsibleInventorySync
		if err := f.db.Where("inventory_id = ?", *got.InventoryID).Order("created_at DESC").First(&history).Error; err != nil {
			t.Fatal(err)
		}
		if string(history.Status) != "failed" || history.Error != msg || history.FinishedAt == nil {
			t.Errorf("sync history = %s %q finished %v, want closed failed with the message", history.Status, history.Error, history.FinishedAt)
		}
	}
	f.wantRunnerFreed(t)
}

// A dynamic source sync on a project or organization default pool that no longer lets its project
// use it is refused and settled with the message naming that default (AC-02).
func TestPoolAdmission_DynamicSourceSyncRefusedForEachDefault(t *testing.T) {
	for _, level := range []string{models.AgentPoolSourceProjectDefault, models.AgentPoolSourceOrganizationDefault} {
		t.Run(level, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			setting := fmt.Sprintf("project %q", f.projectName(t))
			if level == models.AgentPoolSourceProjectDefault {
				f.setDefault(t, &models.Project{}, f.projectA)
			} else {
				f.setDefault(t, &models.Organization{}, f.orgA)
				setting = "the organization"
			}
			inv, src := f.dynamicInventory(t)
			item, err := f.items.RequestSourceSync(t.Context(), src, "manual")
			if err != nil {
				t.Fatal(err)
			}
			if item.AgentPoolID == nil || *item.AgentPoolID != f.poolA || item.AgentPoolSource == nil || *item.AgentPoolSource != level {
				t.Fatalf("source sync placed on %v from %v, want pool A from %s", item.AgentPoolID, item.AgentPoolSource, level)
			}
			f.startA1(t, item.ID)
			f.revokeProject(t)
			want := fmt.Sprintf("Agent pool %q no longer allows the project %q of inventory %q. Allow the project on the pool, or change the default agent pool of %s.",
				f.poolName(t, f.poolA), f.projectName(t), inv.Name, setting)
			if got := f.tokenRefusal(t, item.ID); got != want {
				t.Errorf("detail = %q\nwant     %q", got, want)
			}
			f.wantWorkItemSettled(t, item.ID, want)
			var stored models.AnsibleInventorySource
			if err := f.db.First(&stored, "id = ?", src.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.LastSyncError != want {
				t.Errorf("source last_sync_error = %q, want the message", stored.LastSyncError)
			}
		})
	}
}

// dynamicInventory is a dynamic inventory of project A with one cloud source.
func (f *workItemRunnerFixture) dynamicInventory(t *testing.T) (*models.AnsibleInventory, *models.AnsibleInventorySource) {
	t.Helper()
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA, ProjectID: &f.projectA, Name: "admit-dyn-" + uuid.NewString()[:8], Type: models.InventoryTypeDynamic}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	src := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inv.ID, Name: "admit-src-" + uuid.NewString()[:8], Type: models.InventorySourceTypeAWS, Enabled: true}
	if err := f.db.Create(src).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.WorkItem{})
		f.db.Where("inventory_id = ?", inv.ID).Delete(&models.AnsibleInventorySync{})
		f.db.Where("id = ?", src.ID).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
	})
	return inv, src
}

// An organization-scoped inventory's file sync on a pool that is not organization-wide is refused
// with the organization-scoped wording (AC-02).
func TestPoolAdmission_OrganizationScopedInventoryRefused(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	// Queued while the pool was organization-wide, then narrowed.
	if err := f.db.Model(&models.AgentPool{}).Where("id = ?", f.poolA).Update("organization_scoped", true).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Updates(map[string]any{"project_id": nil, "identity_binding_id": b.ID}).Error; err != nil {
		t.Fatal(err)
	}
	inv.ProjectID = nil
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	f.startA1(t, item.ID)
	if err := f.db.Model(&models.AgentPool{}).Where("id = ?", f.poolA).Update("organization_scoped", false).Error; err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("Agent pool %q no longer allows inventory %q, which belongs to no project. Make the pool available to the whole organization, or change the identity binding of inventory %q.",
		f.poolName(t, f.poolA), inv.Name, inv.Name)
	if got := f.tokenRefusal(t, item.ID); got != want {
		t.Errorf("detail = %q\nwant     %q", got, want)
	}
	f.wantWorkItemSettled(t, item.ID, want)
}

// An admitted attempt keeps getting its token after a revocation: a second request, and a repeat
// after a response the launcher lost, replay the decision (AC-03).
func TestPoolAdmission_AdmittedAttemptKeepsItsToken(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	if code, _ := f.token(t, run.ID); code != http.StatusOK {
		t.Fatalf("first token = %d", code)
	}
	f.revokeProject(t)
	for i := range 2 {
		if code, _ := f.token(t, run.ID); code != http.StatusOK {
			t.Fatalf("token %d after the revocation = %d, want 200", i+2, code)
		}
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusPlanning {
		t.Errorf("the admitted run is %s", got.Status)
	}
}

// A run whose plan was admitted is refused at its apply, a new attempt, after a revocation (AC-03).
func TestPoolAdmission_ApplyAfterARevocationIsRefused(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.allowProject(t)
	ws := f.poolWorkspace(t, models.AgentPoolSourceWorkspace)
	run := f.claimedRun(t, ws, models.AgentPoolSourceWorkspace)
	if code, _ := f.token(t, run.ID); code != http.StatusOK {
		t.Fatalf("plan token = %d", code)
	}
	// The plan finished and the apply was confirmed and queued again on the pool.
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"status": models.RunStatusApplying, "runner_id": nil, "dispatched_at": nil, "claimed_phase": "", "claimed_run_type": "",
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.revokeProject(t)
	f.startA1(t, run.ID)
	want := fmt.Sprintf("Agent pool %q no longer allows workspace %q. Allow the workspace or its project on the pool, or change the workspace's agent pool.", f.poolName(t, f.poolA), ws.Name)
	if got := f.tokenRefusal(t, run.ID); got != want {
		t.Errorf("detail = %q\nwant     %q", got, want)
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored || got.ErrorMessage != want {
		t.Errorf("run = %s %q, want errored with the message", got.Status, got.ErrorMessage)
	}
	wantApplyNeverStarted(t, f.db, run.ID, 2)
}

// An apply whose launcher reports that it could not start it, before any token was issued, changed nothing.
func TestPoolAdmission_FailedStartOfAnApplyLeavesNoUnknownOutcome(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.launcherRouter()
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"status": models.RunStatusApplying, "runner_id": nil, "dispatched_at": nil, "claimed_phase": "", "claimed_run_type": "",
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.startA1(t, run.ID)
	if rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 2, Phase: "apply", Status: "failed", ErrorMessage: "the launcher could not start the job",
	}); rec.Code != http.StatusOK {
		t.Fatalf("failed start = %d %s", rec.Code, rec.Body.String())
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored {
		t.Errorf("run = %s %q, want errored", got.Status, got.ErrorMessage)
	}
	wantApplyNeverStarted(t, f.db, run.ID, 2)
}

// wantApplyNeverStarted asserts that attempt of the run's apply is settled as one that changed nothing:
// closed, without a valid job token, and no reason to keep the workspace from being deleted.
func wantApplyNeverStarted(t *testing.T, db *gorm.DB, runID string, attempt int) {
	t.Helper()
	row, err := repository.NewApplyAttemptRepository(db).Get(t.Context(), runID, attempt)
	if err != nil {
		t.Fatal(err)
	}
	if row.ClosedAt == nil {
		t.Error("the attempt of an apply that never started is still open")
	}
	var tokens int64
	if err := db.Model(&models.APIKey{}).Where("scopes @> jsonb_build_array(?::text) AND (expires_at IS NULL OR expires_at > now())",
		repository.JobScope(models.JobTypeTofuRun, runID)).Count(&tokens).Error; err != nil {
		t.Fatal(err)
	}
	if tokens != 0 {
		t.Errorf("%d job tokens of an apply that never started are still valid", tokens)
	}
	if kept, err := repository.NewWorkspaceRepository(db).HasActiveInfrastructure(row.WorkspaceID); err != nil || kept {
		t.Errorf("HasActiveInfrastructure = %t, %v after an apply that never started, want false", kept, err)
	}
}

// Hosted capacity carries no pool policy and is not checked: on an organization whose only customer
// pool allows nothing, a run, an Ansible job, a source sync, a constructed rebuild and a playbook
// snapshot on the hosted pool each get a token (AC-06).
func TestPoolAdmission_HostedIsNotChecked(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.kubernetesRunners(t)
	f.revokeProject(t)
	hostedBinding, hostedPool, hostedRunner := f.hostedCapacity(t, "admission")
	sync := f.hostedSourceSync(t, hostedPool, hostedRunner)
	if _, err := f.tokenAs(t, hostedRunner, sync.ID); err != nil {
		t.Errorf("hosted source sync token: %v", err)
	}
	run := f.hostedRun(t, hostedPool, hostedBinding, hostedRunner)
	if _, err := f.tokenAs(t, hostedRunner, run.ID); err != nil {
		t.Errorf("hosted run token: %v", err)
	}
	job := f.queuedJob(t, hostedPool, hostedRunner)
	f.startAs(t, hostedRunner, job.ID.String())
	if _, err := f.tokenAs(t, hostedRunner, job.ID.String()); err != nil {
		t.Errorf("hosted Ansible job token: %v", err)
	}
	// A constructed rebuild and a playbook snapshot run on the hosted pool.
	rebuild, err := f.items.RequestInventorySync(t.Context(), f.fileSyncInventory(t, models.InventoryTypeConstructed), "manual")
	if err != nil {
		t.Fatal(err)
	}
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	snapshot, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
	if err != nil {
		t.Fatal(err)
	}
	for name, item := range map[string]*models.WorkItem{"constructed rebuild": rebuild, "playbook snapshot": snapshot} {
		if item.AgentPoolID == nil || *item.AgentPoolID != hostedPool {
			t.Fatalf("%s queued on %v, want the hosted pool", name, item.AgentPoolID)
		}
		f.startAs(t, hostedRunner, item.ID)
		if _, err := f.tokenAs(t, hostedRunner, item.ID); err != nil {
			t.Errorf("%s token: %v", name, err)
		}
	}
}

// An Ansible job whose customer pool no longer lets its project use it is refused at its first token
// for each setting that can choose the pool, and settled failed with a message naming that setting:
// no token or decision exists, its execution is closed and the launcher is free (#1377).
func TestPoolAdmission_AnsibleJobRefusedForEachSource(t *testing.T) {
	const template = "admit-template"
	cases := []struct {
		name   string
		source models.AgentPoolSource
		remedy func(project string) string
	}{
		{"job", models.AgentPoolSourceJob, func(string) string {
			return "Allow the project on the pool, or launch the job on another pool."
		}},
		{"template", models.AgentPoolSourceTemplate, func(string) string {
			return fmt.Sprintf("Allow the project on the pool, or change the agent pool of job template %q.", template)
		}},
		{"deleted template", models.AgentPoolSourceTemplate, func(string) string {
			return "Allow the project on the pool, or launch the job on another pool."
		}},
		{"project default", models.AgentPoolSourceProject, func(p string) string {
			return fmt.Sprintf("Allow the project on the pool, or change the default agent pool of project %q.", p)
		}},
		{"organization default", models.AgentPoolSourceOrganization, func(string) string {
			return "Allow the project on the pool, or change the default agent pool of the organization."
		}},
		{"no source", "", func(string) string {
			return "Allow it on the pool, or change the setting that selects the pool."
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			f.allowProject(t)
			job := f.queuedJob(t, f.poolA, f.runnerA1)
			columns := map[string]any{"agent_pool_source": tc.source}
			if tc.name == "template" {
				columns["template_id"] = f.jobTemplate(t, job, template)
			}
			if err := f.db.Model(job).Updates(columns).Error; err != nil {
				t.Fatal(err)
			}
			f.startA1(t, job.ID.String())
			f.markBusy(t)
			f.revokeProject(t)

			project := f.projectName(t)
			want := fmt.Sprintf("Agent pool %q no longer allows project %q. %s", f.poolName(t, f.poolA), project, tc.remedy(project))
			if got := f.tokenRefusal(t, job.ID.String()); got != want {
				t.Errorf("detail = %q\nwant     %q", got, want)
			}
			f.wantJobRefused(t, job.ID, want)
			f.wantRunnerFreed(t)
			// A second request for the refused attempt finds no active claim.
			if detail := f.tokenRefusal(t, job.ID.String()); detail != "the job has no active claim" {
				t.Errorf("a repeated token request = %q", detail)
			}
		})
	}
}

// wantJobRefused asserts an Ansible job is settled failed with msg, without a token or a decision and
// with its execution closed.
func (f *workItemRunnerFixture) wantJobRefused(t *testing.T, id uuid.UUID, msg string) {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if job.Status != models.AnsibleJobStatusFailed || job.ErrorMessage != msg || job.FinishedAt == nil {
		t.Errorf("job = %s %q finished %v, want failed with the message", job.Status, job.ErrorMessage, job.FinishedAt)
	}
	if job.Placement.IdentityAttempt != 0 || job.Placement.Identity != nil {
		t.Errorf("a refused job recorded a decision: %+v", job.Placement)
	}
	if n := f.jobTokenRows(t, models.JobTypeAnsibleJob, id.String()); n != 0 {
		t.Errorf("a refused job holds %d job tokens", n)
	}
	exec, err := repository.NewRunnerJobExecutionRepository(f.db).GetByJobID(id)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != models.JobExecutionStatusFailed {
		t.Errorf("the refused job's execution = %s, want failed", exec.Status)
	}
}

// jobTemplate is a job template of job's playbook and inventory.
func (f *workItemRunnerFixture) jobTemplate(t *testing.T, job *models.AnsibleJob, name string) uuid.UUID {
	t.Helper()
	tpl := &models.AnsibleJobTemplate{ProjectID: f.projectA, Name: name, PlaybookID: *job.PlaybookID, InventoryID: job.InventoryID}
	if err := f.db.Create(tpl).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJob{}).Where("template_id = ?", tpl.ID).Update("template_id", nil)
		f.db.Unscoped().Delete(&models.AnsibleJobTemplate{}, "id = ?", tpl.ID)
	})
	return tpl.ID
}

// A job admitted before the revocation keeps its token, an organization-wide pool admits a job of
// every project, and a failed start reported with the launcher key settles an unadmitted job with the
// pool's message (#1377).
func TestPoolAdmission_AnsibleJobAdmittedAndFailedStart(t *testing.T) {
	t.Run("admitted before the revocation", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		f.allowProject(t)
		job := f.queuedJob(t, f.poolA, f.runnerA1)
		f.startA1(t, job.ID.String())
		if code, _ := f.token(t, job.ID.String()); code != http.StatusOK {
			t.Fatalf("first token = %d, want 200", code)
		}
		f.revokeProject(t)
		if code, _ := f.token(t, job.ID.String()); code != http.StatusOK {
			t.Errorf("later token = %d, want 200", code)
		}
	})
	t.Run("organization-wide pool", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		f.revokeProject(t) // the grant of the fixture, so only the pool's own scope admits the job
		if err := f.db.Model(&models.AgentPool{}).Where("id = ?", f.poolA).Update("organization_scoped", true).Error; err != nil {
			t.Fatal(err)
		}
		job := f.queuedJob(t, f.poolA, f.runnerA1)
		f.startA1(t, job.ID.String())
		if code, _ := f.token(t, job.ID.String()); code != http.StatusOK {
			t.Errorf("token = %d, want 200", code)
		}
	})
	t.Run("failed start after the revocation", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		f.allowProject(t)
		job := f.queuedJob(t, f.poolA, f.runnerA1)
		if err := f.db.Model(job).Update("agent_pool_source", models.AgentPoolSourceOrganization).Error; err != nil {
			t.Fatal(err)
		}
		f.startA1(t, job.ID.String())
		f.revokeProject(t)
		rec := runnerDo(t, f.launcherRouter(), "a1", http.MethodPost, "/api/v2/runner/jobs/"+job.ID.String()+"/complete", runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Attempt: 1, Status: "failed", ErrorMessage: "the launcher could not start the job",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("failed start = %d %s", rec.Code, rec.Body.String())
		}
		f.wantJobRefused(t, job.ID, fmt.Sprintf("Agent pool %q no longer allows project %q. Allow the project on the pool, or change the default agent pool of the organization.", f.poolName(t, f.poolA), f.projectName(t)))
	})
}

// startA1 claims id as a1 through the start route.
func (f *workItemRunnerFixture) startA1(t *testing.T, id string) {
	t.Helper()
	rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+id+"/start", runnercontract.JobStartRequest{RunnerID: f.runnerA1.ID.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("claiming %s as a1: %d %s", id, rec.Code, rec.Body.String())
	}
}

// launcherRouter serves the token and completion routes as routes.go does: the completion takes the
// launcher key for a failed start.
func (f *workItemRunnerFixture) launcherRouter() *gin.Engine {
	return f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), f.h.JobToken)
		authed.POST("/jobs/:id/complete", f.h.JobComplete)
	})
}

// failedStart reports a failed start of the run's plan with the launcher key of a1.
func (f *workItemRunnerFixture) failedStart(t *testing.T, r *gin.Engine, runID string) *httptest.ResponseRecorder {
	t.Helper()
	return runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+runID+"/complete", runnercontract.JobCompleteRequest{
		RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: "plan", Status: "failed", ErrorMessage: "the launcher could not start the job",
	})
}

// failSettlements makes every update that errors a run fail while armed, standing in for a
// settlement write the database refuses.
func failSettlements(t *testing.T, db *gorm.DB) *atomic.Bool {
	t.Helper()
	armed := &atomic.Bool{}
	armed.Store(true)
	name := "test:fail-settlement-" + uuid.NewString()[:6]
	if err := db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if !armed.Load() || tx.Statement.Table != "runs" {
			return
		}
		if m, ok := tx.Statement.Dest.(map[string]any); ok && m["status"] == models.RunStatusErrored {
			_ = tx.AddError(errors.New("settlement write refused by the test"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Update().Remove(name) })
	return armed
}

// When a refusal cannot be settled, the token request answers 500 and stores nothing; the
// launcher's failed-start report then settles the attempt with the refusal message while the pool
// still refuses it, and with the launcher's text once the grant is back (AC-07).
func TestPoolAdmission_FailedSettlementFallsBackToTheFailedStart(t *testing.T) {
	for name, restore := range map[string]bool{"still refused": false, "grant restored": true} {
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r := f.launcherRouter()
			f.allowProject(t)
			ws := f.poolWorkspace(t, models.AgentPoolSourceWorkspace)
			run := f.claimedRun(t, ws, models.AgentPoolSourceWorkspace)
			f.revokeProject(t)
			armed := failSettlements(t, f.db)
			if rec := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token", nil); rec.Code != http.StatusInternalServerError {
				t.Fatalf("token with a failing settlement = %d %s, want 500", rec.Code, rec.Body.String())
			}
			armed.Store(false)
			if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusPlanning || got.Placement.IdentityAttempt != 0 {
				t.Fatalf("a failed settlement stored something: %s attempt %d", got.Status, got.Placement.IdentityAttempt)
			}
			if n := f.jobTokenRows(t, models.JobTypeTofuRun, run.ID); n != 0 {
				t.Fatalf("a failed settlement minted %d tokens", n)
			}
			want := fmt.Sprintf("Agent pool %q no longer allows workspace %q. Allow the workspace or its project on the pool, or change the workspace's agent pool.", f.poolName(t, f.poolA), ws.Name)
			if restore {
				f.allowProject(t)
				want = "the launcher could not start the job"
			}
			if rec := f.failedStart(t, r, run.ID); rec.Code != http.StatusOK {
				t.Fatalf("failed start = %d %s", rec.Code, rec.Body.String())
			}
			if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored || got.ErrorMessage != want {
				t.Errorf("run = %s %q, want errored with %q", got.Status, got.ErrorMessage, want)
			}
		})
	}
}

// A failed-start report sent with the launcher key for an admitted attempt answers 409 job-admitted
// and leaves the attempt active (AC-07).
func TestPoolAdmission_AdmittedAttemptRefusesTheLauncherKeyReport(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.launcherRouter()
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	if code, _ := f.token(t, run.ID); code != http.StatusOK {
		t.Fatalf("first token = %d", code)
	}
	rec := f.failedStart(t, r, run.ID)
	if rec.Code != http.StatusConflict || errorCode(t, rec.Body.Bytes()) != runnercontract.ErrorCodeJobAdmitted {
		t.Fatalf("launcher-key failed start of an admitted attempt = %d %s, want 409 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeJobAdmitted)
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusPlanning {
		t.Errorf("the admitted run is %s, want still planning", got.Status)
	}
}

// A failed-start report with the launcher key still settles an unadmitted attempt whose pool
// allows it, with the launcher's text (AC-05).
func TestPoolAdmission_UnadmittedFailedStartStillSettles(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.launcherRouter()
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	if rec := f.failedStart(t, r, run.ID); rec.Code != http.StatusOK {
		t.Fatalf("failed start = %d %s", rec.Code, rec.Body.String())
	}
	if got := f.reloadRun(t, run.ID); got.Status != models.RunStatusErrored || got.ErrorMessage != "the launcher could not start the job" {
		t.Errorf("run = %s %q", got.Status, got.ErrorMessage)
	}
}

// A refusal wakes the pool once it is settled, so another launcher of the pool waiting in its
// heartbeat long poll returns before its poll ends (AC-01).
func TestPoolAdmission_RefusalWakesThePool(t *testing.T) {
	f := setupWorkItemRunner(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	hub := wakeup.NewHub(rdb)
	hub.Start(t.Context())
	for deadline := time.Now().Add(2 * time.Second); !hub.Subscribed(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the wakeup hub never subscribed")
		}
	}
	f.h.SetWakeup(hub, rdb, 20*time.Second)
	f.allowProject(t)
	run := f.claimedRun(t, f.poolWorkspace(t, models.AgentPoolSourceWorkspace), models.AgentPoolSourceWorkspace)
	f.revokeProject(t)
	took := make(chan time.Duration, 1)
	go func() {
		_, d := heartbeatWithWait(t, f.r, "a2", f.runnerA2, 15)
		took <- d
	}()
	// Let a2 settle into its wait before the refusal publishes.
	time.Sleep(time.Second)
	f.tokenRefusal(t, run.ID)
	select {
	case d := <-took:
		if d > 5*time.Second {
			t.Errorf("the waiting heartbeat took %s, want it woken by the refusal", d)
		}
	case <-time.After(14 * time.Second):
		t.Fatal("the waiting heartbeat was not woken by the refusal")
	}
}

// A refused older file sync whose inventory already applied a newer request leaves the inventory's
// sync status as the newer request set it (AC-02).
func TestPoolAdmission_RefusedOlderFileSyncKeepsTheNewerStatus(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	f.selectOnProject(t, b.ID)
	inv, item := f.fileSyncClaimed(t)
	// A newer request of the inventory was applied meanwhile.
	newer := item.SyncSequence + 1
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Updates(map[string]any{
		"last_sync_sequence": newer, "applied_sync_sequence": newer, "last_sync_status": "successful", "last_sync_error": "",
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.revokeProject(t)
	f.tokenRefusal(t, item.ID)
	var stored models.AnsibleInventory
	if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if string(stored.LastSyncStatus) != "successful" || stored.LastSyncError != "" {
		t.Errorf("inventory sync status = %s %q, want the newer request's successful", stored.LastSyncStatus, stored.LastSyncError)
	}
	if got := f.reload(t, item.ID); got.Status != models.WorkItemStatusFailed {
		t.Errorf("the refused sync is %s, want failed", got.Status)
	}
}

// An admitted apply finishes after its pool is revoked: its token request replays, and the
// executor's original job token saves the state and completes the run, which reads applied with
// that state version (AC-03).
func TestPoolAdmission_AdmittedApplySavesItsStateAfterARevocation(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobDataRouter(t)
	run := f.seedApplyingRun(t)
	if code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job"); code != http.StatusOK {
		t.Fatalf("first token: %d", code)
	}
	if err := f.db.Exec("DELETE FROM agent_pool_allowed_workspaces WHERE agent_pool_id = ? AND workspace_id = ?", f.poolA, run.WorkspaceID).Error; err != nil {
		t.Fatal(err)
	}
	// The launcher restarted and reconciles its surviving placement: it sends the claim identity the
	// placement's labels carry, as reconcile.go does through Client.JobToken.
	replay := runnerDo(t, r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/token",
		runnercontract.JobTokenRequest{Attempt: 1, Phase: "apply", RunType: "apply"})
	if replay.Code != http.StatusOK {
		t.Fatalf("reconciliation's token request after the revocation: %d %s, want the replay", replay.Code, replay.Body.String())
	}
	base := "/api/v2/runner/jobs/" + run.ID
	for _, call := range []jobDataCall{
		{method: http.MethodPost, path: base + "/state", body: f.stateUpload()},
		{method: http.MethodPost, path: base + "/complete", body: map[string]any{"runner_id": f.runnerA1.ID.String(), "status": "completed", "phase": "apply", "attempt": 1}},
	} {
		if code, ecode, body := f.doJobData(t, r, "job", call); code != http.StatusOK && code != http.StatusCreated {
			t.Fatalf("%s %s with the original token: %d %s %s", call.method, call.path, code, ecode, body)
		}
	}
	var got models.Run
	if err := f.db.First(&got, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != models.RunStatusApplied {
		t.Errorf("run is %s, want applied", got.Status)
	}
	var sv models.StateVersion
	if err := f.db.Where("run_id = ?", run.ID).Order("created_at DESC").First(&sv).Error; err != nil {
		t.Fatalf("the apply saved no state version: %v", err)
	}
	latest, err := repository.NewStateVersionRepository(f.db).GetLatest(run.WorkspaceID)
	if err != nil || latest.ID != sv.ID {
		t.Errorf("current state version = %v (%v), want the apply's %s", latest, err, sv.ID)
	}
}
