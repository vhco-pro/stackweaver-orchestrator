// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A constructed inventory takes as an input only an inventory its editor may read. One the editor
// may not read answers as one that does not exist, and inputs the inventory already has are kept.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestConstructedInventoryInputs

//go:build integration

package ansible

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestConstructedInventoryInputs_GetReturnsErrorWhenInputLookupFails(t *testing.T) {
	f := setupInventoryIdentity(t)
	inventory := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID,
		Name: "invid-constructed-" + uuid.NewString()[:6], Type: models.InventoryTypeConstructed,
	}
	t.Cleanup(func() {
		f.db.Delete(&models.AnsibleConstructedInput{}, "constructed_id = ?", inventory.ID)
		f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID)
	})
	if err := f.db.Create(inventory).Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewAnsibleInventoryRepository(f.db)
	if err := repo.SetConstructedInputs(inventory.ID, []uuid.UUID{f.static}); err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v2/ansible/inventories/" + inventory.ID.String()
	if code, body := f.call(t, http.MethodGet, endpoint, ""); code != http.StatusOK ||
		!strings.Contains(string(body), f.static.String()) {
		t.Fatalf("GET with working input lookup = %d %s, want 200 with input %s", code, body, f.static)
	}

	const hook = "interrupt-constructed-input-lookup"
	var interrupted bool
	if err := f.db.Callback().Query().After("gorm:query").Register(hook, func(tx *gorm.DB) {
		if strings.Contains(tx.Statement.SQL.String(), "JOIN ansible_constructed_inputs ") {
			interrupted = true
			_ = tx.AddError(errors.New("constructed input lookup interrupted"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(hook) })
	code, body := f.call(t, http.MethodGet, endpoint, "")
	if !interrupted {
		t.Fatal("GET did not query the constructed inputs")
	}
	if code != http.StatusInternalServerError || !strings.Contains(string(body), `"errors":`) {
		t.Fatalf("GET with interrupted input lookup = %d %s, want a JSON:API 500 error", code, body)
	}
}

func TestConstructedInventoryInputs_AreInventoriesTheEditorMayRead(t *testing.T) {
	f := setupInventoryIdentity(t)
	sfx := uuid.NewString()[:6]
	var team models.Team
	if err := f.db.First(&team, "organization_id = ? AND name = ?", f.orgID, "owners").Error; err != nil {
		t.Fatal(err)
	}
	other := &models.Project{ID: uuid.New(), OrganizationID: f.orgID, Name: "invid-inputs-" + sfx}
	inventory := func(name string, project *uuid.UUID, typ models.InventoryType) *models.AnsibleInventory {
		return &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgID, ProjectID: project, Name: "invid-" + name + "-" + sfx, Type: typ}
	}
	constructed := inventory("constructed", &f.projectID, models.InventoryTypeConstructed)
	elsewhere := inventory("elsewhere", &other.ID, models.InventoryTypeStatic)
	kept := inventory("kept", &other.ID, models.InventoryTypeStatic)
	elsewhereConstructed := inventory("elsewhere-constructed", &other.ID, models.InventoryTypeConstructed)
	organizationWide := inventory("org", nil, models.InventoryTypeStatic)
	// Registered before the rows exist, so a failed insert leaves nothing behind either.
	t.Cleanup(func() {
		f.db.Delete(&models.AnsibleConstructedInput{}, "constructed_id = ?", constructed.ID)
		f.db.Where("team_id = ? AND project_id = ?", team.ID, other.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("id IN ?", []uuid.UUID{constructed.ID, elsewhere.ID, kept.ID, elsewhereConstructed.ID, organizationWide.ID}).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})

	for _, row := range []any{other, constructed, elsewhere, kept, elsewhereConstructed, organizationWide} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	repo := repository.NewAnsibleInventoryRepository(f.db)
	// As someone who manages the organization's Ansible resources set it up.
	if err := repo.SetConstructedInputs(constructed.ID, []uuid.UUID{f.static, kept.ID}); err != nil {
		t.Fatal(err)
	}
	inputs := func(t *testing.T) []uuid.UUID {
		t.Helper()
		stored, err := repo.ListConstructedInputs(constructed.ID)
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]uuid.UUID, len(stored))
		for i := range stored {
			ids[i] = stored[i].ID
		}
		return ids
	}
	set := func(t *testing.T, ids ...uuid.UUID) (int, string) {
		t.Helper()
		list := make([]string, len(ids))
		for i, id := range ids {
			list[i] = id.String()
		}
		code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+constructed.ID.String(),
			neighbourDocument(t, "ansible-inventories", map[string]any{"input-inventory-ids": list}, nil, nil))
		return code, string(body)
	}

	// Under another name the team's member holds only the grants on projects.
	if err := f.db.Model(&team).Update("name", "editors-"+sfx).Error; err != nil {
		t.Fatal(err)
	}
	before := []uuid.UUID{f.static, kept.ID}
	missing := uuid.New()
	// The whole answer for an input that does not exist; every refusal below must equal it.
	_, notFound := set(t, f.static, missing)
	if want := "Input inventory " + missing.String() + " not found in this organization"; !strings.Contains(notFound, want) {
		t.Fatalf("an input that does not exist is refused with %s, want %q in it", notFound, want)
	}
	asMissing := func(id uuid.UUID) string { return strings.ReplaceAll(notFound, missing.String(), id.String()) }
	for name, input := range map[string]*models.AnsibleInventory{
		"an inventory of a project the editor has no access to":            elsewhere,
		"a constructed inventory of a project the editor has no access to": elsewhereConstructed,
		"an organization-wide inventory the editor may not read":           organizationWide,
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			code, detail := set(t, f.static, kept.ID, input.ID)
			if want := asMissing(input.ID); code != http.StatusBadRequest || detail != want {
				t.Errorf("the edit = %d %s, want 400 %s, the answer for an inventory that does not exist", code, detail, want)
			}
			if got := inputs(t); !slices.Equal(got, before) {
				t.Errorf("the refused edit left the inputs %v, want %v", got, before)
			}
		})
	}
	t.Run("kept: the inputs it already has, in another order", func(t *testing.T) {
		if code, detail := set(t, kept.ID, f.static); code != http.StatusOK {
			t.Fatalf("the edit = %d %s, want 200", code, detail)
		}
		if got, want := inputs(t), []uuid.UUID{kept.ID, f.static}; !slices.Equal(got, want) {
			t.Errorf("inputs = %v, want %v", got, want)
		}
	})
	t.Run("refused: an input that was removed is added like any other", func(t *testing.T) {
		if code, detail := set(t, f.static); code != http.StatusOK {
			t.Fatalf("removing an input = %d %s, want 200", code, detail)
		}
		if code, detail := set(t, f.static, kept.ID); code != http.StatusBadRequest || detail != asMissing(kept.ID) {
			t.Errorf("adding it back = %d %s, want 400 %s", code, detail, asMissing(kept.ID))
		}
		if got, want := inputs(t), []uuid.UUID{f.static}; !slices.Equal(got, want) {
			t.Errorf("inputs = %v, want %v", got, want)
		}
	})
	t.Run("allowed: an inventory of a project the editor may run jobs in", func(t *testing.T) {
		write := "write"
		if err := f.db.Create(&models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: other.ID, Access: &write}).Error; err != nil {
			t.Fatal(err)
		}
		if code, detail := set(t, f.static, elsewhere.ID); code != http.StatusOK {
			t.Fatalf("the edit = %d %s, want 200", code, detail)
		}
		if got, want := inputs(t), []uuid.UUID{f.static, elsewhere.ID}; !slices.Equal(got, want) {
			t.Errorf("inputs = %v, want %v", got, want)
		}
		// Dropped from the list, the earlier input is one the request adds again.
		if code, detail := set(t, f.static, elsewhereConstructed.ID); code != http.StatusBadRequest || !strings.Contains(detail, "cannot be inputs") {
			t.Errorf("a readable constructed inventory = %d %q, want the refusal of its type", code, detail)
		}
	})
}
