// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A credential edit is applied to the row it was authorized on, and leaves a concurrent edit of other
// fields in place.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialEdit

//go:build integration

package ansible

import (
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// credentialEditFixture is a credential in the caller's project, and another project of the same
// organization.
type credentialEditFixture struct {
	*neighbourScopeFixture
	project uuid.UUID
	other   uuid.UUID
	cred    uuid.UUID
	team    models.Team
	sfx     string
}

func setupCredentialEdit(t *testing.T) *credentialEditFixture {
	t.Helper()
	f := &credentialEditFixture{neighbourScopeFixture: setupNeighbourScope(t), sfx: uuid.NewString()[:6]}
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.First(&f.team, "organization_id = ? AND name = ?", project.OrganizationID, "owners").Error; err != nil {
		t.Fatal(err)
	}
	other := &models.Project{ID: uuid.New(), OrganizationID: project.OrganizationID, Name: "crededit-" + f.sfx}
	cred := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: project.OrganizationID, ProjectID: &project.ID, Name: "crededit-" + f.sfx, Type: models.CredentialTypeSSH, Username: "before"}
	for _, row := range []any{other, cred} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	f.project, f.other, f.cred = project.ID, other.ID, cred.ID
	t.Cleanup(func() {
		f.db.Where("id = ?", f.cred).Delete(&models.AnsibleCredential{})
		f.db.Where("id = ?", f.other).Delete(&models.Project{})
	})
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewCredentialHandler(ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte("0123456789abcdef0123456789abcdef")),
		orgRepo, projectRepo, auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router.PATCH("/api/v2/ansible/credentials/:id", h.Update)
	f.router.DELETE("/api/v2/ansible/credentials/:id", h.Delete)
	return f
}

// projectGrantsOnly renames the owners team, so its member holds only the grants on projects.
func (f *credentialEditFixture) projectGrantsOnly(t *testing.T) {
	t.Helper()
	if err := f.db.Model(&f.team).Update("name", "editors-"+f.sfx).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *credentialEditFixture) set(t *testing.T, column string, value any) {
	t.Helper()
	if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_credentials SET "+column+" = ? WHERE id = ?", value, f.cred).Error; err != nil { //nolint:gosec // G202: the test's own column names
		t.Error(err)
	}
}

func (f *credentialEditFixture) stored(t *testing.T) models.AnsibleCredential {
	t.Helper()
	var c models.AnsibleCredential
	if err := f.db.First(&c, "id = ?", f.cred).Error; err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *credentialEditFixture) edit(t *testing.T, attrs map[string]any) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPatch, "/api/v2/ansible/credentials/"+f.cred.String(), neighbourDocument(t, "ansible-credentials", attrs, nil, nil))
}

// beforeCredentialWrite runs fn once, after the request's permission check and before it writes:
// right before the locking read of the row, or before the row's update or delete when there is no such
// read.
func (f *credentialEditFixture) beforeCredentialWrite(t *testing.T, fn func()) (ran func() bool) {
	t.Helper()
	name := "test:before-credential-write-" + uuid.NewString()[:8]
	var once sync.Once
	done := false
	run := func() { once.Do(func() { done = true; fn() }) }
	if err := f.db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if _, locking := tx.Statement.Clauses["FOR"]; locking && tx.Statement.Table == "ansible_credentials" {
			run()
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Callback().Update().Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "ansible_credentials" {
			run()
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Callback().Delete().Before("gorm:delete").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "ansible_credentials" {
			run()
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.db.Callback().Delete().Remove(name)
		_ = f.db.Callback().Query().Remove(name)
		_ = f.db.Callback().Update().Remove(name)
	})
	return func() bool { return done }
}

func TestCredentialEdit_RefusedAfterAMoveOutOfTheCallersProject(t *testing.T) {
	f := setupCredentialEdit(t)
	f.projectGrantsOnly(t)

	ran := f.beforeCredentialWrite(t, func() { f.set(t, "project_id", f.other) })
	code, body := f.edit(t, map[string]any{"username": "edited"})
	if !ran() {
		t.Fatal("the edit never reached the write")
	}
	if code != http.StatusForbidden {
		t.Errorf("an edit of a credential that moved before its row was locked = %d, want 403 (%s)", code, body)
	}
	if c := f.stored(t); c.ProjectID == nil || *c.ProjectID != f.other || c.Username != "before" {
		t.Errorf("a refused edit left the credential in %v with username %q, want %s and before", c.ProjectID, c.Username, f.other)
	}

	// The same edit passes where the caller may write.
	f.set(t, "project_id", f.project)
	if code, body := f.edit(t, map[string]any{"username": "edited"}); code != http.StatusOK {
		t.Errorf("the edit in the caller's project = %d, want 200 (%s)", code, body)
	}
}

func TestCredentialEdit_FollowsAMoveTheCallerMayWriteIn(t *testing.T) {
	f := setupCredentialEdit(t)

	ran := f.beforeCredentialWrite(t, func() { f.set(t, "project_id", f.other) })
	if code, body := f.edit(t, map[string]any{"username": "followed"}); code != http.StatusOK || !ran() {
		t.Fatalf("an owner's edit of a credential that moved = %d (hook ran %t), want 200 (%s)", code, ran(), body)
	}
	if c := f.stored(t); c.ProjectID == nil || *c.ProjectID != f.other || c.Username != "followed" {
		t.Errorf("after the edit the credential is in %v with username %q, want %s and followed", c.ProjectID, c.Username, f.other)
	}
}

func TestCredentialEdit_KeepsAConcurrentEditOfAnotherField(t *testing.T) {
	f := setupCredentialEdit(t)

	ran := f.beforeCredentialWrite(t, func() { f.set(t, "description", "concurrent") })
	if code, body := f.edit(t, map[string]any{"username": "edited"}); code != http.StatusOK || !ran() {
		t.Fatalf("an edit = %d (hook ran %t), want 200 (%s)", code, ran(), body)
	}
	if c := f.stored(t); c.Description != "concurrent" || c.Username != "edited" {
		t.Errorf("after both edits the credential has description %q and username %q, want concurrent and edited", c.Description, c.Username)
	}
}

func (f *credentialEditFixture) remove(t *testing.T) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodDelete, "/api/v2/ansible/credentials/"+f.cred.String(), "")
}

func (f *credentialEditFixture) exists(t *testing.T) bool {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", f.cred).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestCredentialDelete_RefusedAfterItLeftTheCallersProject(t *testing.T) {
	for name, destination := range map[string]func(f *credentialEditFixture) any{
		"made organization-wide":   func(*credentialEditFixture) any { return nil },
		"moved to another project": func(f *credentialEditFixture) any { return f.other },
	} {
		t.Run(name, func(t *testing.T) {
			f := setupCredentialEdit(t)
			f.projectGrantsOnly(t)

			ran := f.beforeCredentialWrite(t, func() { f.set(t, "project_id", destination(f)) })
			code, body := f.remove(t)
			if !ran() {
				t.Fatal("the delete never reached the row")
			}
			if code != http.StatusForbidden || !f.exists(t) {
				t.Errorf("a delete of a credential that left the caller's project = %d (kept %t), want 403 and kept (%s)", code, f.exists(t), body)
			}

			// The same delete passes where the caller may write.
			f.set(t, "project_id", f.project)
			if code, body := f.remove(t); code != http.StatusNoContent || f.exists(t) {
				t.Errorf("the delete in the caller's project = %d (kept %t), want 204 and gone (%s)", code, f.exists(t), body)
			}
		})
	}
}

func TestCredentialDelete_FollowsAMoveTheCallerMayWriteIn(t *testing.T) {
	f := setupCredentialEdit(t)

	ran := f.beforeCredentialWrite(t, func() { f.set(t, "project_id", nil) })
	if code, body := f.remove(t); code != http.StatusNoContent || !ran() || f.exists(t) {
		t.Errorf("an owner's delete of a credential that moved = %d (hook ran %t, kept %t), want 204 and gone (%s)", code, ran(), f.exists(t), body)
	}
}
