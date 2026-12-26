// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The inventory list holds the inventories the caller may read, each judged as its own read judges it,
// and its pages and totals count those alone.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryList

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestInventoryList_HoldsTheInventoriesTheCallerMayRead(t *testing.T) {
	f := setupCredentialUse(t)
	repo := repository.NewAnsibleInventoryRepository(f.db)
	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	handler := NewInventoryHandler(ansiblesvc.NewInventoryService(repo, orgs), repo, orgs, projects,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects),
		nil, nil, repository.NewVCSConnectionRepository(f.db))
	router := storedAsSentRouter()
	router.GET("/api/v2/organizations/:name/ansible/inventories", handler.List)
	router.GET("/api/v2/ansible/inventories/:id", handler.Get)

	// One of no project, last by name, beside those of the two projects.
	orgWide := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org, Name: "zz-orgwide-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
	if err := f.db.Create(orgWide).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleInventory{}, "id = ?", orgWide.ID) })
	for _, id := range []uuid.UUID{f.ownInventory, f.sibInventory, orgWide.ID} {
		if err := repo.ReplaceSyncedLevels(id, nil, []models.AnsibleInventorySyncedLevel{
			{Level: models.InventoryLevelAll, Variables: models.InventoryVariables{"token": "of " + id.String()}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	var all []models.AnsibleInventory
	if err := f.db.Where("organization_id = ?", f.org).Order("name").Find(&all).Error; err != nil {
		t.Fatal(err)
	}

	type page struct {
		Data []syncedResource
		Meta struct {
			Pagination struct {
				Total int `json:"total-count"`
				Pages int `json:"total-pages"`
			}
		}
	}
	list := func(t *testing.T, size, number int) page {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodGet,
			fmt.Sprintf("/api/v2/organizations/%s/ansible/inventories?page[size]=%d&page[number]=%d", f.orgName, size, number), f.member, "")
		assertStatus(t, "the list", code, body, http.StatusOK)
		var p page
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, tc := range []struct {
		name     string
		org      *models.TeamOrganizationAccess
		projects map[uuid.UUID]string
		orgWide  bool // whether the caller may read the one of no project
	}{
		{"playbook read", &models.TeamOrganizationAccess{ReadAnsiblePlaybooks: true}, nil, true},
		{"playbook read, and read on one project", &models.TeamOrganizationAccess{ReadAnsiblePlaybooks: true}, map[uuid.UUID]string{f.sibling: "read"}, true},
		{"inventory read", &models.TeamOrganizationAccess{ReadAnsibleInventories: true}, nil, true},
		{"read on one project alone", nil, map[uuid.UUID]string{f.sibling: "read"}, false},
		{"read on both projects alone", nil, map[uuid.UUID]string{f.projectID: "read", f.sibling: "read"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.grant(t, tc.org, tc.projects)
			var want []string
			for i := range all {
				code, _ := storedAsSentCall(t, router, http.MethodGet, "/api/v2/ansible/inventories/"+all[i].ID.String(), f.member, "")
				if code == http.StatusOK {
					want = append(want, all[i].ID.String())
				}
			}
			if len(want) == 0 || slices.Contains(want, orgWide.ID.String()) != tc.orgWide {
				t.Fatalf("the caller may read %v, the case needs some, with the one of no project among them: %v", want, tc.orgWide)
			}

			whole := list(t, 100, 1)
			var got []string
			for _, r := range whole.Data {
				got = append(got, r.ID)
				if v, set := r.Attributes.SyncedVariables["token"]; set && v != "of "+r.ID {
					t.Errorf("%s shows the variables %v", r.ID, r.Attributes.SyncedVariables)
				}
			}
			if !reflect.DeepEqual(got, want) || whole.Meta.Pagination.Total != len(want) {
				t.Errorf("the list holds %v and counts %d, want %v", got, whole.Meta.Pagination.Total, want)
			}

			// Page by page: every page full, and no more pages than the readable ones fill.
			got = nil
			for number := 1; number <= len(want); number++ {
				p := list(t, 1, number)
				if len(p.Data) != 1 || p.Meta.Pagination.Pages != len(want) {
					t.Fatalf("page %d holds %d of %d pages, want 1 of %d", number, len(p.Data), p.Meta.Pagination.Pages, len(want))
				}
				got = append(got, p.Data[0].ID)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("page by page the list holds %v, want %v", got, want)
			}
		})
	}

	// A page whose offset no integer holds is past the end, not an earlier page.
	f.grant(t, &models.TeamOrganizationAccess{ReadAnsibleInventories: true}, nil)
	if p := list(t, 4, math.MaxInt/4+2); len(p.Data) != 0 || p.Meta.Pagination.Total != len(all) {
		t.Errorf("a page past every offset holds %d of %d inventories, want none of %d", len(p.Data), p.Meta.Pagination.Total, len(all))
	}

	// To someone outside the organization it does not exist.
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "invlist-" + uuid.NewString()[:8], Email: uuid.NewString()[:8] + "@invlist.test"}
	if err := f.db.Create(outsider).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.User{}, "id = ?", outsider.ID) })
	known, knownBody := storedAsSentCall(t, router, http.MethodGet, "/api/v2/organizations/"+f.orgName+"/ansible/inventories", outsider.ID, "")
	unknown, unknownBody := storedAsSentCall(t, router, http.MethodGet, "/api/v2/organizations/no-such-"+uuid.NewString()[:8]+"/ansible/inventories", outsider.ID, "")
	if known != http.StatusNotFound || known != unknown || string(knownBody) != string(unknownBody) {
		t.Errorf("the list to an outsider = %d %s, of an unknown organization = %d %s; want the same 404", known, knownBody, unknown, unknownBody)
	}

	// Who may read none is told so.
	f.grant(t, &models.TeamOrganizationAccess{ManageTeams: true}, nil)
	code, body := storedAsSentCall(t, router, http.MethodGet, "/api/v2/organizations/"+f.orgName+"/ansible/inventories", f.member, "")
	assertStatus(t, "the list of a caller who may read no inventory", code, body, http.StatusForbidden)
}

// Deleting an inventory that constructed inventories use names those the caller may read, and says
// when there are others.
func TestInventoryDelete_NamesTheUsersTheCallerMayRead(t *testing.T) {
	f := setupCredentialUse(t)
	repo := repository.NewAnsibleInventoryRepository(f.db)
	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	handler := NewInventoryHandler(ansiblesvc.NewInventoryService(repo, orgs), repo, orgs, projects,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects),
		nil, nil, repository.NewVCSConnectionRepository(f.db))
	router := storedAsSentRouter()
	router.DELETE("/api/v2/ansible/inventories/:id", handler.Delete)

	uses := func(project uuid.UUID, name string) string {
		t.Helper()
		inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org, ProjectID: &project, Name: name + uuid.NewString()[:8], Type: models.InventoryTypeConstructed}
		if err := f.db.Create(inv).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Exec("DELETE FROM ansible_constructed_inputs WHERE constructed_id = ?", inv.ID)
			f.db.Delete(&models.AnsibleInventory{}, "id = ?", inv.ID)
		})
		f.exec(t, "INSERT INTO ansible_constructed_inputs (constructed_id, input_id, position) VALUES (?, ?, 0)", inv.ID, f.ownInventory)
		return inv.Name
	}
	refused := func(what string, named, unnamed []string, others bool) {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodDelete, "/api/v2/ansible/inventories/"+f.ownInventory.String(), f.member, "")
		assertStatus(t, what, code, body, http.StatusConflict)
		for _, name := range named {
			if !strings.Contains(string(body), name) {
				t.Errorf("%s: %s does not name %s", what, body, name)
			}
		}
		for _, name := range unnamed {
			if strings.Contains(string(body), name) {
				t.Errorf("%s: %s names %s", what, body, name)
			}
		}
		if strings.Contains(string(body), "may not read") != others {
			t.Errorf("%s: %s, want it to say that there are others: %v", what, body, others)
		}
	}

	theirs := uses(f.sibling, "sib-constructed-")
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})
	refused("one the caller may not read", nil, []string{theirs}, true)
	own := uses(f.projectID, "own-constructed-")
	refused("one of each", []string{own}, []string{theirs}, true)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin", f.sibling: "read"})
	refused("two the caller may read", []string{own, theirs}, nil, false)
}
