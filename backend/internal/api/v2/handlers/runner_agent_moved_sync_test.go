// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A waiting sync runs only in the project it was queued in: one whose inventory is in another project
// at its first token is refused, and the next request queues a sync there.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestMovedFileSync|TestMovedSourceSync'

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestMovedFileSync_RefusedAtItsFirstToken(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	f.selectOnProject(t, b.ID)
	// The other project selects the same binding, so only the move can refuse the sync.
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "syncmove-" + uuid.NewString()[:8], IdentityBindingID: &b.ID}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?) ON CONFLICT DO NOTHING", f.poolA, other.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, other.ID)
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})

	inv, item := f.fileSyncClaimed(t)
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", f.projectA)
	})
	rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/token", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "moved to another project") {
		t.Errorf("first token of a sync whose inventory moved = %d %s, want 409 naming the move", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, item.ID).Placement; got.Identity != nil || got.IdentityAttempt != 0 {
		t.Errorf("the refused token recorded a decision: attempt %d, %+v", got.IdentityAttempt, got.Identity)
	}
}

// A waiting sync a later request reuses takes the project of that request.
func TestMovedFileSync_ReusedByARequestInTheNewProject(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.kubernetesRunners(t)
	b := f.binding(t, f.poolA, "files")
	f.selectOnProject(t, b.ID)
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "syncmove-" + uuid.NewString()[:8], IdentityBindingID: &b.ID}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?) ON CONFLICT DO NOTHING", f.poolA, other.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, other.ID)
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})

	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	first, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}
	inv.ProjectID = &other.ID
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("project_id", f.projectA)
	})
	again, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Fatalf("the request in the new project designated %s, want the waiting sync %s", again.ID, first.ID)
	}
	if got := f.reload(t, first.ID); got.ProjectID == nil || *got.ProjectID != other.ID {
		t.Errorf("the reused sync is in project %v, want %s", got.ProjectID, other.ID)
	}
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+first.ID+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}); rec.Code != http.StatusOK {
		t.Fatalf("claiming %s: %d %s", first.ID, rec.Code, rec.Body.String())
	}
	if code, tok := f.token(t, first.ID); code != http.StatusOK || tok.Identity == nil || tok.Identity.BindingID != b.ID.String() {
		t.Errorf("first token of the reused sync = %d, identity %+v; want binding %s", code, tok.Identity, b.ID)
	}
}

func TestMovedSourceSync_RefusedAtItsFirstTokenAndReplaced(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, hostedPool, runner := f.hostedCapacity(t, "hosted-workload-identity")
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "srcmove-" + uuid.NewString()[:8]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.Project{}) })

	// One sync is claimed and one waits when the inventory moves.
	claimed := f.hostedSourceSync(t, hostedPool, runner)
	var src models.AnsibleInventorySource
	if err := f.db.First(&src, "id = ?", claimed.InventorySourceID).Error; err != nil {
		t.Fatal(err)
	}
	waiting, err := f.items.RequestSourceSync(t.Context(), &src, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", src.InventoryID).Update("project_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}
	rec := runnerDo(t, f.r, "hosted", http.MethodPost, "/api/v2/runner/jobs/"+claimed.ID+"/token", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "moved to another project") {
		t.Errorf("first token of a source sync whose inventory moved = %d %s, want 409 naming the move", rec.Code, rec.Body.String())
	}

	next, err := f.items.RequestSourceSync(t.Context(), &src, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == waiting.ID || next.ProjectID == nil || *next.ProjectID != other.ID {
		t.Errorf("the request in the new project gave %s in %v, want a new sync in %s", next.ID, next.ProjectID, other.ID)
	}
	if got := f.reload(t, waiting.ID); got.Status != models.WorkItemStatusCanceled || !strings.Contains(got.ErrorMessage, next.ID) {
		t.Errorf("the waiting sync of the old project = %s %q, want canceled naming %s", got.Status, got.ErrorMessage, next.ID)
	}
	f.startAs(t, runner, next.ID)
	if _, err := f.tokenAs(t, runner, next.ID); err != nil {
		t.Errorf("first token of the new sync: %v", err)
	}
}
