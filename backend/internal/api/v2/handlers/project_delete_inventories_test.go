// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A project that still has inventories is not deleted, by name or by ID.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestProjectDelete_WithInventories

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
)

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
				f.db.Where("id = ?", project.ID).Delete(&models.Project{})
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
				f.db.Where("id = ?", project.ID).Delete(&models.Project{})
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
// project lock. One answers 204 and records the deletion; the other removed no row, answers 404 and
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
				f.db.Where("id = ?", project.ID).Delete(&models.Project{})
			})
			var raced atomic.Bool
			secondCode := make(chan int, 1)
			cb := "test:delete-before-project-lock-" + uuid.NewString()[:8]
			if err := f.db.Callback().Query().Before("gorm:query").Register(cb, func(tx *gorm.DB) {
				if _, locking := tx.Statement.Clauses["FOR"]; !locking || tx.Statement.Table != "projects" {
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
			_ = f.db.Callback().Query().Remove(cb)
			if !raced.Load() {
				t.Fatal("the delete never took its project lock")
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
