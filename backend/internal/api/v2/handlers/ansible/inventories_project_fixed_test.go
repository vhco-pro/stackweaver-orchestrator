// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An inventory's project is chosen when it is created and cannot be changed by an update.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryProjectIsFixed

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestInventoryProjectIsFixed(t *testing.T) {
	f := setupInventoryIdentity(t)
	sfx := uuid.NewString()[:6]
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "invfixed-" + sfx}
	orgScoped := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, Name: "invid-org-" + sfx, Type: models.InventoryTypeStatic}
	for _, row := range []any{other, orgScoped} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", f.vcs).Updates(map[string]any{"project_id": f.projectID, "description": ""})
		f.db.Where("id = ?", orgScoped.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	edit := func(t *testing.T, id uuid.UUID, project, description string) (int, []byte) {
		t.Helper()
		return f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id.String(),
			neighbourDocument(t, "ansible-inventories", map[string]any{"description": description}, map[string]string{"project": project}, nil))
	}
	stored := func(t *testing.T, id uuid.UUID) models.AnsibleInventory {
		t.Helper()
		var inv models.AnsibleInventory
		if err := f.db.First(&inv, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		return inv
	}

	for name, project := range map[string]string{"another project": other.ID.String(), "a project that does not exist": uuid.NewString()} {
		t.Run("refused: "+name, func(t *testing.T) {
			code, body := edit(t, f.vcs, project, "refused-"+sfx)
			if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "cannot be changed") {
				t.Errorf("a change of project = %d (%s), want 422", code, body)
			}
			if inv := stored(t, f.vcs); inv.ProjectID == nil || *inv.ProjectID != f.projectID || inv.Description == "refused-"+sfx {
				t.Errorf("a refused change wrote project %v, description %q", inv.ProjectID, inv.Description)
			}
		})
	}
	t.Run("refused: an organization inventory into a project", func(t *testing.T) {
		if code, body := edit(t, orgScoped.ID, other.ID.String(), "refused-"+sfx); code != http.StatusUnprocessableEntity {
			t.Errorf("a change of project = %d (%s), want 422", code, body)
		}
		if inv := stored(t, orgScoped.ID); inv.ProjectID != nil || inv.Description != "" {
			t.Errorf("a refused change wrote project %v, description %q", inv.ProjectID, inv.Description)
		}
	})
	t.Run("allowed: naming its own project", func(t *testing.T) {
		if code, body := edit(t, f.vcs, f.projectID.String(), "kept-"+sfx); code != http.StatusOK {
			t.Fatalf("an edit naming the inventory's project = %d (%s), want 200", code, body)
		}
		if inv := stored(t, f.vcs); inv.ProjectID == nil || *inv.ProjectID != f.projectID || inv.Description != "kept-"+sfx {
			t.Errorf("after the edit: project %v, description %q", inv.ProjectID, inv.Description)
		}
	})
}
