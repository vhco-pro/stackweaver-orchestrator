// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The API rules of launch-on-inventory-change (#1398, AC-07, AC-08, AC-09): who may turn it on, for
// which inventory, which saves adopt the inventory's applied state as the template's baseline, and
// how a refused launch is served.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryTrigger

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

type inventoryTriggerFixture struct {
	*neighbourScopeFixture
	path   string    // the template's
	vcs    [2]string // two VCS inventories with an applied state
	writer uuid.UUID // may edit job templates and not launch jobs
}

func setupInventoryTrigger(t *testing.T) *inventoryTriggerFixture {
	t.Helper()
	f := &inventoryTriggerFixture{neighbourScopeFixture: setupNeighbourScope(t)}
	f.path = "/api/v2/ansible/job-templates/" + f.template.String()
	var org models.Organization
	if err := f.db.First(&org, "name = ?", f.orgName).Error; err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	writer := &models.User{ID: uuid.New(), ZitadelSubject: "invtrig-" + sfx, Email: "invtrig-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "invtrig-" + sfx}
	f.writer = writer.ID
	rows := []any{
		writer, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: writer.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: writer.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageAnsibleJobTemplates: true},
	}
	for i, commit := range []string{"c1", "d1"} {
		inventory := &models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: org.ID, Name: "invtrig-" + commit + "-" + sfx, Type: models.InventoryTypeVCS,
			AppliedCommit: commit, AppliedContentDigest: strings.Repeat(commit, 32), AppliedSource: "acme/" + commit + "@main:hosts.yml",
		}
		f.vcs[i] = inventory.ID.String()
		rows = append(rows, inventory)
	}
	t.Cleanup(func() {
		f.db.Where("project_id = ?", f.projectID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id IN ?", f.vcs[:]).Delete(&models.AnsibleInventory{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("organization_id = ? AND user_id = ?", org.ID, writer.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", writer.ID).Delete(&models.User{})
	})
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	return f
}

// patch sends attrs, and the inventory when one is given, as the user.
func (f *inventoryTriggerFixture) patch(t *testing.T, user uuid.UUID, attrs map[string]any, inventory string) (int, []byte) {
	t.Helper()
	var toOne map[string]string
	if inventory != "" {
		toOne = map[string]string{"inventory": inventory}
	}
	return storedAsSentCall(t, f.router, http.MethodPatch, f.path, user, neighbourDocument(t, "ansible-job-templates", attrs, toOne, nil))
}

func (f *inventoryTriggerFixture) mustPatch(t *testing.T, attrs map[string]any, inventory string) map[string]any {
	t.Helper()
	code, body := f.patch(t, f.member, attrs, inventory)
	if code != http.StatusOK {
		t.Fatalf("PATCH %v: status %d (%s)", attrs, code, body)
	}
	var doc struct{ Data storedAsSentResource }
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Data.Attributes
}

func (f *inventoryTriggerFixture) row(t *testing.T) models.AnsibleJobTemplate {
	t.Helper()
	var row models.AnsibleJobTemplate
	if err := f.db.First(&row, "id = ?", f.template).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

func (f *inventoryTriggerFixture) set(t *testing.T, columns map[string]any) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).UpdateColumns(columns).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *inventoryTriggerFixture) wantBaseline(t *testing.T, commit string) {
	t.Helper()
	row := f.row(t)
	if row.InventoryTriggerCommit != commit || row.InventoryTriggerDigest != strings.Repeat(commit, 32) || row.InventoryTriggerSource != "acme/"+commit+"@main:hosts.yml" {
		t.Errorf("baseline = %q %q %q, want the state %s of its inventory", row.InventoryTriggerCommit, row.InventoryTriggerDigest, row.InventoryTriggerSource, commit)
	}
}

const (
	inventoryTrigger = "launch-on-inventory-change"
	staleCommit      = "stale"
)

// AC-08: turning the setting on, and moving a template that has it to another inventory, take the
// permission to launch and a VCS inventory; a refusal leaves the template as it was.
func TestInventoryTrigger_UpdateRefusals(t *testing.T) {
	f := setupInventoryTrigger(t)
	refused := func(name string, user uuid.UUID, attrs map[string]any, inventory string, want int, detail string) {
		t.Run(name, func(t *testing.T) {
			before := f.row(t)
			code, body := f.patch(t, user, attrs, inventory)
			if code != want || !strings.Contains(string(body), detail) {
				t.Errorf("status %d (%s), want %d saying %q", code, body, want, detail)
			}
			after := f.row(t)
			if after.LaunchOnInventoryChange != before.LaunchOnInventoryChange || after.InventoryID != before.InventoryID ||
				after.Disabled != before.Disabled || after.Description != before.Description || after.InventoryTriggerCommit != before.InventoryTriggerCommit {
				t.Errorf("the refused update changed the template: %+v", after)
			}
		})
	}
	const needsLaunch, needsVCS = "permission to launch jobs from this template", "Launch when the inventory changes needs a VCS inventory"

	refused("on for a static inventory", f.member, map[string]any{inventoryTrigger: true, "description": "x"}, "", http.StatusUnprocessableEntity, needsVCS)
	refused("on without execute", f.writer, map[string]any{inventoryTrigger: true, "description": "x"}, f.vcs[0], http.StatusForbidden, needsLaunch)

	f.mustPatch(t, map[string]any{inventoryTrigger: true}, f.vcs[0])
	refused("another inventory without execute", f.writer, map[string]any{}, f.vcs[1], http.StatusForbidden, needsLaunch)
	refused("a static inventory while on", f.member, map[string]any{}, f.inventory2, http.StatusUnprocessableEntity, needsVCS)
	f.mustPatch(t, map[string]any{"enabled": false}, "")
	refused("re-enabled without execute", f.writer, map[string]any{"enabled": true}, "", http.StatusForbidden, needsLaunch)
	f.mustPatch(t, map[string]any{"enabled": true}, "")

	// Someone who may edit and not launch keeps every other edit, turning the setting off included.
	if code, body := f.patch(t, f.writer, map[string]any{"description": "edited", inventoryTrigger: true}, ""); code != http.StatusOK {
		t.Errorf("an edit that leaves the setting on: status %d (%s), want 200", code, body)
	}
	if code, body := f.patch(t, f.writer, map[string]any{inventoryTrigger: false}, f.inventory2); code != http.StatusOK {
		t.Errorf("turning it off with a static inventory: status %d (%s), want 200", code, body)
	}
}

// AC-08: a template is not created with the setting on by someone who may not launch, or for an
// inventory that is not a VCS inventory; one that may be is stored with its baseline.
func TestInventoryTrigger_Create(t *testing.T) {
	f := setupInventoryTrigger(t)
	create := func(t *testing.T, user uuid.UUID, inventory string) (string, int, []byte) {
		t.Helper()
		attrs := neighbourName()
		attrs[inventoryTrigger] = true
		code, body := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/job-templates", user,
			neighbourDocument(t, "ansible-job-templates", attrs, f.own("inventory", inventory), nil))
		return attrs["name"].(string), code, body
	}
	for name, c := range map[string]struct {
		user      uuid.UUID
		inventory string
		want      int
	}{
		"without execute":  {f.writer, f.vcs[0], http.StatusForbidden},
		"static inventory": {f.member, f.inventoryID, http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			template, code, body := create(t, c.user, c.inventory)
			if code != c.want {
				t.Errorf("status %d (%s), want %d", code, body, c.want)
			}
			var n int64
			if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("project_id = ? AND name = ?", f.projectID, template).Count(&n).Error; err != nil || n != 0 {
				t.Errorf("%d template(s) stored (%v), want none", n, err)
			}
		})
	}
	template, code, body := create(t, f.member, f.vcs[0])
	if code != http.StatusCreated {
		t.Fatalf("status %d (%s), want 201", code, body)
	}
	var row models.AnsibleJobTemplate
	if err := f.db.First(&row, "project_id = ? AND name = ?", f.projectID, template).Error; err != nil {
		t.Fatal(err)
	}
	if !row.LaunchOnInventoryChange || row.InventoryTriggerCommit != "c1" {
		t.Errorf("stored on=%v with baseline %q, want on at c1", row.LaunchOnInventoryChange, row.InventoryTriggerCommit)
	}
}

// AC-07: turning the setting on, another inventory while it is on, and enabling the template again
// adopt the applied state and clear the last refusal; any other save leaves both.
func TestInventoryTrigger_SavesThatAdoptTheAppliedState(t *testing.T) {
	f := setupInventoryTrigger(t)
	stale := map[string]any{"inventory_trigger_commit": staleCommit, "inventory_trigger_error": "refused", "inventory_trigger_error_at": time.Now()}
	adopts := func(name string, attrs map[string]any, inventory, commit string) {
		t.Run(name, func(t *testing.T) {
			f.set(t, stale)
			got := f.mustPatch(t, attrs, inventory)
			f.wantBaseline(t, commit)
			if got["inventory-change-launch-error"] != nil || f.row(t).InventoryTriggerErrorAt != nil {
				t.Errorf("the save left the refusal %v", got["inventory-change-launch-error"])
			}
		})
	}
	adopts("turned on", map[string]any{inventoryTrigger: true}, f.vcs[0], "c1")
	adopts("another inventory", map[string]any{}, f.vcs[1], "d1")
	f.mustPatch(t, map[string]any{"enabled": false}, "")
	adopts("enabled again", map[string]any{"enabled": true}, "", "d1")

	f.set(t, stale)
	for name, attrs := range map[string]map[string]any{
		"another field": {"description": "edited"}, "already on": {inventoryTrigger: true}, "disabled": {"enabled": false},
	} {
		f.mustPatch(t, attrs, "")
		if got := f.row(t).InventoryTriggerCommit; got != staleCommit {
			t.Errorf("%s: the save moved the baseline to %q", name, got)
		}
	}
}

// AC-09: the template serves the setting and why its last inventory-change launch was refused.
func TestInventoryTrigger_ServesTheRefusal(t *testing.T) {
	f := setupInventoryTrigger(t)
	got := f.mustPatch(t, map[string]any{"description": "first"}, "")
	if on, ok := got[inventoryTrigger]; !ok || on != false {
		t.Errorf("%s = %v (present %v), want false", inventoryTrigger, on, ok)
	}
	if e, ok := got["inventory-change-launch-error"]; !ok || e != nil {
		t.Errorf("inventory-change-launch-error = %v (present %v), want null", e, ok)
	}
	f.mustPatch(t, map[string]any{inventoryTrigger: true}, f.vcs[0])
	f.set(t, map[string]any{"inventory_trigger_error": "playbook does not belong to this project", "inventory_trigger_error_at": time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)})
	got = f.mustPatch(t, map[string]any{"description": "second"}, "")
	e, _ := got["inventory-change-launch-error"].(map[string]any)
	if got[inventoryTrigger] != true || e["message"] != "playbook does not belong to this project" || e["at"] != "2026-12-22T09:30:00Z" {
		t.Errorf("served %v and %v, want on with the message and its time", got[inventoryTrigger], e)
	}
}

func TestInventoryTrigger_SourceEditRequiresExecuteInTemplateProject(t *testing.T) {
	f := setupInventoryTrigger(t)
	inventoryID := uuid.MustParse(f.vcs[0])
	var inventory models.AnsibleInventory
	var member models.TeamMember
	if err := f.db.First(&inventory, "id = ?", inventoryID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.First(&member, "user_id = ?", f.writer).Error; err != nil {
		t.Fatal(err)
	}

	project := &models.Project{OrganizationID: inventory.OrganizationID, Name: "inventory-" + inventoryID.String()}
	conn := &models.VCSConnection{OrganizationID: inventory.OrganizationID, Provider: models.VCSProviderGitHub, AccountName: project.Name}
	grant := &models.TeamProjectAccess{TeamID: member.TeamID, Access: new("admin")}
	for _, row := range []any{project, conn} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Delete(&models.TeamProjectAccess{}, "team_id = ? AND project_id IN ?", member.TeamID, []uuid.UUID{project.ID, f.projectID})
		f.db.Model(&inventory).Updates(map[string]any{"project_id": nil, "vcs_connection_id": nil})
		f.db.Delete(conn)
		f.db.Delete(project)
	})
	grant.ProjectID = project.ID
	if err := f.db.Create(grant).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&inventory).Updates(map[string]any{
		"project_id": project.ID, "vcs_connection_id": conn.ID,
		"vcs_repository": "acme/inventory", "vcs_branch": "main", "inventory_path": "hosts.yml",
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.mustPatch(t, map[string]any{inventoryTrigger: true}, inventoryID.String())

	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	inventories := repository.NewAnsibleInventoryRepository(f.db)
	handler := NewInventoryHandler(ansiblesvc.NewInventoryService(inventories, orgs), inventories, orgs, projects,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects),
		nil, nil, repository.NewVCSConnectionRepository(f.db))
	f.router.PATCH("/api/v2/ansible/inventories/:id", handler.Update)
	patch := func(attrs map[string]any, want int) {
		t.Helper()
		code, body := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/ansible/inventories/"+inventoryID.String(), f.writer,
			neighbourDocument(t, "ansible-inventories", attrs, nil, nil))
		if code != want {
			t.Errorf("PATCH %v: status %d (%s), want %d", attrs, code, body, want)
		}
	}
	patch(map[string]any{"inventory-path": "hosts.yml"}, http.StatusOK)
	edit := map[string]any{"inventory-path": "replacement.yml"}
	patch(edit, http.StatusForbidden)
	template := f.row(t)
	sync := &models.AnsibleInventorySync{InventoryID: inventory.ID, Status: models.InventorySyncStatusSuccessful, Commit: "c2"}
	if err := f.db.Create(sync).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(sync) })
	job := &models.AnsibleJob{
		ProjectID: template.ProjectID, TemplateID: &template.ID, PlaybookID: &template.PlaybookID,
		InventoryID: inventory.ID, TriggerInventorySyncID: &sync.ID, Status: models.AnsibleJobStatusPending,
		LaunchType: models.JobLaunchInventoryChange, QueuedAt: new(time.Now()),
	}
	if err := f.db.Create(job).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(job) })
	f.mustPatch(t, map[string]any{inventoryTrigger: false}, "")
	patch(edit, http.StatusForbidden)
	if err := f.db.First(&inventory, "id = ?", inventoryID).Error; err != nil {
		t.Fatal(err)
	}
	if inventory.InventoryPath != "hosts.yml" {
		t.Errorf("the refused PATCH stored inventory path %q", inventory.InventoryPath)
	}

	if err := f.db.Create(&models.TeamProjectAccess{TeamID: member.TeamID, ProjectID: f.projectID, Access: new("admin")}).Error; err != nil {
		t.Fatal(err)
	}
	patch(edit, http.StatusOK)
}
