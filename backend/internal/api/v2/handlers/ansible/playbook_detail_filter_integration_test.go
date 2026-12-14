// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"sort"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestPlaybookDetailTemplateListFiltersByPlaybook (AC-20): the organization's job template list
// with filter[playbook-id] returns only that playbook's templates in the organization, paginated.
func TestPlaybookDetailTemplateListFiltersByPlaybook(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.templateRoutes()
	var want []string
	for _, name := range []string{"a", "b", "c"} {
		want = append(want, f.template(t, name).ID.String())
	}
	sort.Strings(want)

	other := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "pbdetail-other-" + f.sfx}
	f.create(t, other, func() { f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", other.ID) })
	otherTpl := f.template(t, "other")
	if err := f.db.Model(otherTpl).Update("playbook_id", other.ID).Error; err != nil {
		t.Fatal(err)
	}

	// Another organization's playbook and template.
	org2 := &models.Organization{ID: uuid.New(), Name: "pbdetail-org2-" + f.sfx}
	f.create(t, org2, func() { f.db.Delete(&models.Organization{}, "id = ?", org2.ID) })
	project2 := &models.Project{ID: uuid.New(), OrganizationID: org2.ID, Name: "pbdetail-proj2-" + f.sfx}
	f.create(t, project2, func() { f.db.Delete(&models.Project{}, "id = ?", project2.ID) })
	foreign := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project2.ID, Name: "pbdetail-foreign-" + f.sfx}
	f.create(t, foreign, func() { f.db.Delete(&models.AnsiblePlaybook{}, "id = ?", foreign.ID) })
	inv2 := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org2.ID, Name: "pbdetail-inv2-" + f.sfx, Type: models.InventoryTypeStatic}
	f.create(t, inv2, func() { f.db.Delete(&models.AnsibleInventory{}, "id = ?", inv2.ID) })
	foreignTpl := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project2.ID, PlaybookID: foreign.ID, InventoryID: inv2.ID, Name: "foreign-" + f.sfx}
	f.create(t, foreignTpl, func() { f.db.Delete(&models.AnsibleJobTemplate{}, "id = ?", foreignTpl.ID) })

	list := "/organizations/" + f.org.Name + "/ansible/job-templates?filter[playbook-id]="
	var got []string
	for page, size := range map[int]int{1: 2, 2: 1} {
		code, body := f.get(t, list+f.playbook.ID.String()+"&page[size]=2&page[number]="+string(rune('0'+page)))
		if code != http.StatusOK {
			t.Fatalf("page %d answered %d", page, code)
		}
		data, _ := body["data"].([]any)
		if len(data) != size {
			t.Errorf("page %d holds %d templates, want %d", page, len(data), size)
		}
		for _, d := range data {
			res, _ := d.(map[string]any)
			got = append(got, res["id"].(string))
		}
		meta, _ := body["meta"].(map[string]any)
		pagination, _ := meta["pagination"].(map[string]any)
		if pagination["total-count"] != float64(3) || pagination["total-pages"] != float64(2) {
			t.Errorf("page %d pagination = %v, want 3 templates over 2 pages", page, pagination)
		}
	}
	sort.Strings(got)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("the filtered pages hold %v, want the playbook's templates %v", got, want)
	}

	_, body := f.get(t, list+foreign.ID.String())
	if data, _ := body["data"].([]any); len(data) != 0 {
		t.Errorf("filtering by another organization's playbook returned %d templates", len(data))
	}
	if code, _ := f.get(t, list+"not-a-uuid"); code != http.StatusBadRequest {
		t.Errorf("a malformed filter[playbook-id] answered %d, want 400", code)
	}
}
