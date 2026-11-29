// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An inventory edit is authorized against the row it writes: the caller's permission is the one they
// hold where the inventory is when its row is locked.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryEditPermission

//go:build integration

package ansible

import (
	"net/http"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// beforeInventoryLock runs fn once, right before the next locking read of ansible_inventories.
func beforeInventoryLock(t *testing.T, db *gorm.DB, fn func()) (ran func() bool) {
	t.Helper()
	name := "test:before-inventory-lock-" + uuid.NewString()[:8]
	var once sync.Once
	done := false
	if err := db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if _, locking := tx.Statement.Clauses["FOR"]; locking && tx.Statement.Table == "ansible_inventories" {
			once.Do(func() { done = true; fn() })
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Callback().Query().Remove(name) })
	return func() bool { return done }
}

func TestInventoryEditPermission_CheckedOnTheLockedRow(t *testing.T) {
	f := setupInventoryIdentity(t)
	sfx := uuid.NewString()[:6]
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "invedit-" + sfx}
	constructed := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "invid-con-" + sfx, Type: models.InventoryTypeConstructed}
	for _, row := range []any{other, constructed} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	// The fixture's team is the owners team, which may do everything; under another name its member
	// holds only the grant on the fixture's project.
	if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.orgID, "owners").Update("name", "editors-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.vcs).Updates(map[string]any{"project_id": f.projectID, "identity_binding_id": nil})
		f.db.Where("id = ?", constructed.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})

	cases := []struct {
		name   string
		id     uuid.UUID
		attrs  map[string]any
		column string
	}{
		{"identity binding", f.vcs, map[string]any{"identity-binding-id": f.binding.ID.String()}, "identity_binding_id"},
		{"description", f.vcs, map[string]any{"description": "edited-" + sfx}, "description"},
		{"repository path", f.vcs, map[string]any{"vcs_repository": "acme/edited-" + sfx}, "vcs_repository"},
		{"constructed limit", constructed.ID, map[string]any{"constructed-limit": "web-" + sfx}, "constructed_limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			place := func(project uuid.UUID) {
				if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET project_id = ? WHERE id = ?", project, tc.id).Error; err != nil {
					t.Error(err)
				}
			}
			stored := func() (project uuid.UUID, value *string) {
				var row struct {
					ProjectID uuid.UUID
					Value     *string
				}
				if err := f.db.Raw("SELECT project_id, "+tc.column+"::text AS value FROM ansible_inventories WHERE id = ?", tc.id).Scan(&row).Error; err != nil { //nolint:gosec // G202: the test's own column names
					t.Fatal(err)
				}
				return row.ProjectID, row.Value
			}
			edit := func() (int, []byte) {
				return f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+tc.id.String(), neighbourDocument(t, "ansible-inventories", tc.attrs, nil, nil))
			}

			// The caller may not edit the inventory once it is in the other project.
			place(other.ID)
			if code, body := edit(); code != http.StatusForbidden {
				t.Fatalf("an edit in a project without permission = %d, want 403 (%s)", code, body)
			}
			place(f.projectID)
			_, before := stored()

			ran := beforeInventoryLock(t, f.db, func() { place(other.ID) })
			code, body := edit()
			if !ran() {
				t.Fatal("the edit took no locking read of the inventory")
			}
			if code != http.StatusForbidden {
				t.Errorf("an edit of an inventory that moved before its row was locked = %d, want 403 (%s)", code, body)
			}
			project, after := stored()
			if project != other.ID {
				t.Errorf("the edit moved the inventory to %s, want it left in %s", project, other.ID)
			}
			if (before == nil) != (after == nil) || (before != nil && *before != *after) {
				t.Errorf("the edit wrote %s", tc.column)
			}

			// The same edit passes where the caller may write.
			place(f.projectID)
			if code, body := edit(); code != http.StatusOK {
				t.Errorf("the edit in the caller's project = %d, want 200 (%s)", code, body)
			}
		})
	}
}

func TestInventoryEditPermission_FollowsAMove(t *testing.T) {
	f := setupInventoryIdentity(t)
	sfx := uuid.NewString()[:6]
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "invedit-" + sfx}
	constructed := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "invid-con-" + sfx, Type: models.InventoryTypeConstructed}
	for _, row := range []any{other, constructed, &models.AnsibleConstructedInput{ConstructedID: constructed.ID, InputID: f.vcs}} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("constructed_id = ?", constructed.ID).Delete(&models.AnsibleConstructedInput{})
		f.db.Where("id = ?", constructed.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	place := func(project uuid.UUID) {
		if err := f.db.Session(&gorm.Session{NewDB: true}).Exec("UPDATE ansible_inventories SET project_id = ? WHERE id = ?", project, constructed.ID).Error; err != nil {
			t.Error(err)
		}
	}
	inputs := func() []uuid.UUID {
		var ids []uuid.UUID
		if err := f.db.Model(&models.AnsibleConstructedInput{}).Where("constructed_id = ?", constructed.ID).Order("position").Pluck("input_id", &ids).Error; err != nil {
			t.Fatal(err)
		}
		return ids
	}
	edit := func(limit string) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+constructed.ID.String(), neighbourDocument(t, "ansible-inventories",
			map[string]any{"constructed-limit": limit, "input-inventory-ids": []string{f.static.String()}}, nil, nil))
	}

	// An owner may write in both projects: the edit is authorized again and leaves the move in place.
	ran := beforeInventoryLock(t, f.db, func() { place(other.ID) })
	if code, body := edit("followed-" + sfx); code != http.StatusOK || !ran() {
		t.Fatalf("an owner's edit of an inventory that moved = %d (hook ran %t), want 200 (%s)", code, ran(), body)
	}
	var row models.AnsibleInventory
	if err := f.db.First(&row, "id = ?", constructed.ID).Error; err != nil {
		t.Fatal(err)
	}
	if row.ProjectID == nil || *row.ProjectID != other.ID || row.ConstructedLimit != "followed-"+sfx {
		t.Errorf("after the edit the inventory is in %v with limit %q, want %s and followed-%s", row.ProjectID, row.ConstructedLimit, other.ID, sfx)
	}
	if got := inputs(); len(got) != 1 || got[0] != f.static {
		t.Errorf("inputs = %v, want [%s]", got, f.static)
	}

	// Without permission in the other project neither the fields nor the inputs are written.
	if err := f.db.Where("constructed_id = ?", constructed.ID).Delete(&models.AnsibleConstructedInput{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.Team{}).Where("organization_id = ? AND name = ?", f.orgID, "owners").Update("name", "editors-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	place(f.projectID)
	beforeInventoryLock(t, f.db, func() { place(other.ID) })
	if code, body := edit("refused-" + sfx); code != http.StatusForbidden {
		t.Errorf("an edit of an inventory that moved out of the caller's project = %d, want 403 (%s)", code, body)
	}
	if got := inputs(); len(got) != 0 {
		t.Errorf("a refused edit wrote the inputs %v", got)
	}
}

// A move needs inventory write permission in the project the inventory goes to, besides the one it is in.
func TestInventoryEditPermission_MoveNeedsWriteInTheDestination(t *testing.T) {
	f := setupInventoryIdentity(t)
	sfx := uuid.NewString()[:6]
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "invedit-" + sfx}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	var team models.Team
	if err := f.db.First(&team, "organization_id = ? AND name = ?", f.orgID, "owners").Error; err != nil {
		t.Fatal(err)
	}
	// Under another name the team's member holds only the grants on projects.
	if err := f.db.Model(&team).Update("name", "editors-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{})
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.vcs).Updates(map[string]any{"project_id": f.projectID, "description": ""})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	grant := func(t *testing.T, access string) {
		t.Helper()
		if err := f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{}).Error; err != nil {
			t.Fatal(err)
		}
		if access == "" {
			return
		}
		if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: other.ID, Access: &access}).Error; err != nil {
			t.Fatal(err)
		}
	}
	move := func(t *testing.T, to uuid.UUID, description string) (int, []byte) {
		t.Helper()
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+f.vcs.String(),
			neighbourDocument(t, "ansible-inventories", map[string]any{"description": description}, map[string]string{"project": to.String()}, nil))
	}
	stored := func(t *testing.T) models.AnsibleInventory {
		t.Helper()
		var inv models.AnsibleInventory
		if err := f.db.First(&inv, "id = ?", f.vcs).Error; err != nil {
			t.Fatal(err)
		}
		return inv
	}

	// Naming the project the inventory is in is no move.
	if code, body := move(t, f.projectID, "stays-"+sfx); code != http.StatusOK {
		t.Fatalf("an edit naming the inventory's own project = %d, want 200 (%s)", code, body)
	}
	for _, access := range []string{"", "read"} {
		t.Run("refused with access "+access, func(t *testing.T) {
			grant(t, access)
			code, body := move(t, other.ID, "refused-"+sfx)
			if code != http.StatusForbidden {
				t.Errorf("a move = %d, want 403 (%s)", code, body)
			}
			inv := stored(t)
			if inv.ProjectID == nil || *inv.ProjectID != f.projectID {
				t.Errorf("a refused move left the inventory in %v, want %s", inv.ProjectID, f.projectID)
			}
			if inv.Description != "stays-"+sfx {
				t.Errorf("a refused move wrote the description %q", inv.Description)
			}
			f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.vcs).Updates(map[string]any{"project_id": f.projectID, "description": "stays-" + sfx})
		})
	}
	t.Run("allowed with write in both projects", func(t *testing.T) {
		grant(t, "admin")
		if code, body := move(t, other.ID, "moved-"+sfx); code != http.StatusOK {
			t.Fatalf("a move = %d, want 200 (%s)", code, body)
		}
		if inv := stored(t); inv.ProjectID == nil || *inv.ProjectID != other.ID || inv.Description != "moved-"+sfx {
			t.Errorf("after the move the inventory is in %v with description %q", inv.ProjectID, inv.Description)
		}
	})
}
