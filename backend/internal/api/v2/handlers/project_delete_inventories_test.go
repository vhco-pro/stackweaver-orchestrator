// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A project that still has workspaces, inventories, credentials, variable sets, workflows or an
// Ansible configuration is not deleted, by name or by ID.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestProjectDelete

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestProjectCreate_OrganizationDeletedAfterLookup(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projcreate-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := storedAsSentRouter()
	router.POST("/api/v2/organizations/:name/projects", h.Create)

	const hook = "test:delete-organization-before-project-create-lock"
	var deleted bool
	t.Cleanup(func() {
		if deleted {
			if _, err := orgRepo.Purge(org.ID, true); err != nil {
				t.Errorf("purging test organization: %v", err)
			}
		}
	})
	if err := f.db.Callback().Query().Before("gorm:query").Register(hook, func(tx *gorm.DB) {
		lock, locking := tx.Statement.Clauses["FOR"]
		if deleted || !locking || lock.Expression != (clause.Locking{Strength: "KEY SHARE"}) || tx.Statement.Table != "organizations" {
			return
		}
		deleted = true
		removed, err := orgRepo.Tombstone(org.ID, f.creator.ID)
		if err != nil || !removed {
			t.Fatalf("deleting organization: removed = %t, error = %v", removed, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Callback().Query().Remove(hook); err != nil {
			t.Errorf("removing query callback: %v", err)
		}
	})

	code, body := storedAsSentCall(t, router, http.MethodPost, "/api/v2/organizations/"+org.Name+"/projects", f.creator.ID,
		storedAsSentDocument(t, "projects", map[string]any{"name": "late"}))
	if !deleted {
		t.Fatal("the organization was never deleted")
	}
	if code != http.StatusNotFound || !strings.Contains(string(body), "Organization not found") {
		t.Errorf("creating project after organization delete: %d (%s), want 404 Organization not found", code, body)
	}
}

func TestProjectDelete_WithInventories(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projdel-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)

	for name, path := range map[string]func(models.Project) string{
		"by name": func(p models.Project) string { return "/api/v2/organizations/" + org.Name + "/projects/" + p.Name },
		"by ID":   func(p models.Project) string { return "/api/v2/projects/" + p.ID.String() },
	} {
		t.Run(name, func(t *testing.T) {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel-" + uuid.NewString()[:8]}
			inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "projdel-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
			for _, row := range []any{&project, &inv} {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
				f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
			})
			code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
			if code != http.StatusConflict || !strings.Contains(string(body), "inventories") {
				t.Errorf("deleting a project with an inventory = %d (%s), want 409 naming inventories", code, body)
			}
			var stored models.AnsibleInventory
			if err := f.db.First(&stored, "id = ?", inv.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.ProjectID == nil || *stored.ProjectID != project.ID {
				t.Errorf("the inventory is in %v, want %s", stored.ProjectID, project.ID)
			}
			if err := f.db.First(&models.Project{}, "id = ?", project.ID).Error; err != nil {
				t.Fatalf("the refused delete removed the project: %v", err)
			}

			if err := f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{}).Error; err != nil {
				t.Fatal(err)
			}
			if code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, ""); code != http.StatusNoContent {
				t.Errorf("deleting the project without inventories = %d (%s), want 204", code, body)
			}
		})
	}
}

// Project-owned resources with detachable project links still prevent deletion.
// Workspaces keep their project and are retired with it.
func TestProjectDelete_WithOwnedResources(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projdel-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)

	type owned struct {
		table, named string
		row          any
	}
	resources := func(project uuid.UUID) []owned {
		name := "projdel-" + uuid.NewString()[:8]
		return []owned{
			{"ansible_credentials", "Ansible credentials", &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project, Name: name, Type: models.CredentialTypeSSH}},
			{"variable_sets", "variable sets", &models.VariableSet{ID: "varset-" + uuid.NewString()[:12], OrganizationID: org.ID, ProjectID: &project, Name: name}},
			{"ansible_workflows", "Ansible workflows", &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: org.ID, ProjectID: project, Name: name}},
			{"ansible_configs", "Ansible configuration", &models.AnsibleConfig{ID: uuid.New(), ProjectID: &project, ConfigContent: "[defaults]", CreatedByID: f.creator.ID, UpdatedByID: f.creator.ID}},
		}
	}
	remaining := func(t *testing.T, table string, project uuid.UUID) int64 {
		t.Helper()
		var n int64
		if err := f.db.Table(table).Where("project_id = ?", project).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	for name, path := range map[string]func(models.Project) string{
		"by name": func(p models.Project) string { return "/api/v2/organizations/" + org.Name + "/projects/" + p.Name },
		"by ID":   func(p models.Project) string { return "/api/v2/projects/" + p.ID.String() },
	} {
		t.Run(name, func(t *testing.T) {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel-" + uuid.NewString()[:8]}
			if err := f.db.Create(&project).Error; err != nil {
				t.Fatal(err)
			}
			rows := resources(project.ID)
			t.Cleanup(func() {
				for _, r := range rows {
					f.db.Delete(r.row)
				}
				f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
			})
			for _, r := range rows {
				if err := f.db.Create(r.row).Error; err != nil {
					t.Fatalf("create in %s: %v", r.table, err)
				}
			}

			// All of them together, then one fewer each time.
			for i := range rows {
				code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
				if code != http.StatusConflict {
					t.Fatalf("deleting a project that owns %s = %d (%s), want 409", rows[i].named, code, body)
				}
				if strings.Contains(string(body), "Delete what it owns") {
					t.Errorf("409 detail still gives blanket delete advice: %s", body)
				}
				if !strings.Contains(string(body), "Move those resources where supported, or delete them, before deleting the project.") {
					t.Errorf("409 detail does not advise moving where supported or deleting: %s", body)
				}
				for j, r := range rows {
					if named := strings.Contains(string(body), r.named); named != (j >= i) {
						t.Errorf("with %d kinds left the answer names %s: %v (%s)", len(rows)-i, r.named, named, body)
					}
					if j >= i && remaining(t, r.table, project.ID) != 1 {
						t.Errorf("the refused delete changed the project's %s", r.named)
					}
				}
				if err := f.db.Delete(rows[i].row).Error; err != nil {
					t.Fatal(err)
				}
			}
			if code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, ""); code != http.StatusNoContent {
				t.Errorf("deleting the emptied project = %d (%s), want 204", code, body)
			}
		})
	}
}

// An inventory created between the first check and the locked one refuses the delete, and only a
// delete that happened is recorded.
func TestProjectDelete_WithInventories_RecordsOnlyADelete(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projdel-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), activity.NewService(repository.NewAuditLogRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	rec := &countingRecorder{}
	h.SetRecorder(rec)
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)

	for name, path := range map[string]func(models.Project) string{
		"by name": func(p models.Project) string { return "/api/v2/organizations/" + org.Name + "/projects/" + p.Name },
		"by ID":   func(p models.Project) string { return "/api/v2/projects/" + p.ID.String() },
	} {
		t.Run(name, func(t *testing.T) {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel-" + uuid.NewString()[:8]}
			if err := f.db.Create(&project).Error; err != nil {
				t.Fatal(err)
			}
			inv := models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "projdel-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
			t.Cleanup(func() {
				f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{})
				f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
			})
			recorded := func() int { return rec.deletes(project.ID) }
			var once sync.Once
			cb := "test:create-before-project-lock-" + uuid.NewString()[:8]
			if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
				if _, locking := tx.Statement.Clauses["FOR"]; locking && tx.Statement.Table == "projects" {
					once.Do(func() {
						if err := f.db.Session(&gorm.Session{NewDB: true}).Create(&inv).Error; err != nil {
							t.Error(err)
						}
					})
				}
			}); err != nil {
				t.Fatal(err)
			}
			code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
			_ = f.db.Callback().Query().Remove(cb)
			if code != http.StatusConflict {
				t.Errorf("delete = %d (%s), want 409", code, body)
			}
			if err := f.db.First(&models.Project{}, "id = ?", project.ID).Error; err != nil {
				t.Errorf("the refused delete removed the project: %v", err)
			}
			if n := recorded(); n != 0 {
				t.Errorf("the refused delete recorded %d deletions", n)
			}

			if err := f.db.Where("id = ?", inv.ID).Delete(&models.AnsibleInventory{}).Error; err != nil {
				t.Fatal(err)
			}
			if code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, ""); code != http.StatusNoContent {
				t.Errorf("delete = %d (%s), want 204", code, body)
			}
			if n := recorded(); n != 1 {
				t.Errorf("the delete recorded %d deletions, want 1", n)
			}
		})
	}
}

// Two deletes of one project race: the second runs to completion just before the first takes its
// first lock, the one that keeps new work items out. One answers 204 and records the deletion; the other removed no row, answers 404 and
// records nothing (AC-23).
func TestProjectDelete_ConcurrentDeletesRecordOne(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "projdel-"+f.sfx)
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), activity.NewService(repository.NewAuditLogRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	rec := &countingRecorder{}
	h.SetRecorder(rec)
	router := storedAsSentRouter()
	router.DELETE("/api/v2/organizations/:name/projects/:project_name", h.Delete)
	router.DELETE("/api/v2/projects/:id", h.DeleteByID)

	for name, path := range map[string]func(models.Project) string{
		"by name": func(p models.Project) string { return "/api/v2/organizations/" + org.Name + "/projects/" + p.Name },
		"by ID":   func(p models.Project) string { return "/api/v2/projects/" + p.ID.String() },
	} {
		t.Run(name, func(t *testing.T) {
			project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "projdel-" + uuid.NewString()[:8]}
			if err := f.db.Create(&project).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				f.db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
			})
			var raced atomic.Bool
			secondCode := make(chan int, 1)
			cb := "test:delete-before-project-lock-" + uuid.NewString()[:8]
			if err := f.db.Callback().Raw().Before("gorm:raw").Register(cb, func(tx *gorm.DB) {
				if !strings.Contains(tx.Statement.SQL.String(), "stackweaver.work_item_parent:") {
					return
				}
				if raced.CompareAndSwap(false, true) {
					code, _ := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
					secondCode <- code
				}
			}); err != nil {
				t.Fatal(err)
			}
			code, body := storedAsSentCall(t, router, http.MethodDelete, path(project), f.creator.ID, "")
			_ = f.db.Callback().Raw().Remove(cb)
			if !raced.Load() {
				t.Fatal("the delete never took its first lock")
			}
			if second := <-secondCode; second != http.StatusNoContent {
				t.Errorf("the delete that ran first = %d, want 204", second)
			}
			if code != http.StatusNotFound {
				t.Errorf("the delete that found the project gone = %d (%s), want 404", code, body)
			}
			if n := rec.deletes(project.ID); n != 1 {
				t.Errorf("%d deletions recorded, want 1", n)
			}
		})
	}
}

// countingRecorder records the handler's audit events in memory, so these tests count the deletions
// a delete records without audit tables in the shared test database.
type countingRecorder struct {
	mu     sync.Mutex
	events []coreaudit.Event
}

func (r *countingRecorder) Record(ctx context.Context, ev coreaudit.Event) error {
	return r.RecordAll(ctx, []coreaudit.Event{ev})
}

func (r *countingRecorder) RecordAll(_ context.Context, evs []coreaudit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, evs...)
	return nil
}

func (r *countingRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return r }

// deletes counts the delete events recorded for the project.
func (r *countingRecorder) deletes(projectID uuid.UUID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events {
		if ev.Action == "delete" && ev.ProjectID != nil && *ev.ProjectID == projectID {
			n++
		}
	}
	return n
}
