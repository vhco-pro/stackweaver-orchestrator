// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// A work item is read by those who can read what it syncs: the playbook or inventory it captures,
// or the run whose configuration it fetches. The list, its total and the single read agree.
func TestWorkItems_ReadFollowsTheTarget(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	create := func(row any) {
		t.Helper()
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	readable := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "readable-" + f.sfx}
	closed := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "closed-" + f.sfx}
	readers := f.team(t, f.orgA, "readers-"+f.sfx, f.member)
	access := "read"
	grant := &models.TeamProjectAccess{ID: uuid.New(), TeamID: readers.ID, ProjectID: readable.ID, Access: &access}
	create(readable)
	create(closed)
	create(grant)
	items := map[string]*models.WorkItem{}
	var itemIDs []string
	for name, project := range map[string]*models.Project{"readable": readable, "closed": closed} {
		playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "pb-" + f.sfx}
		inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &project.ID, Name: "inv-" + name + f.sfx}
		workspace := &models.Workspace{ID: "ws-" + uuid.NewString()[:16], ProjectID: project.ID, Name: "ws-" + name + f.sfx}
		run := &models.Run{ID: "run-" + uuid.NewString()[:16], WorkspaceID: workspace.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply}
		for _, row := range []any{playbook, inventory, workspace, run} {
			create(row)
		}
		items[name+" playbook"] = &models.WorkItem{Kind: models.WorkItemPlaybookSnapshot, PlaybookID: &playbook.ID}
		items[name+" inventory"] = &models.WorkItem{Kind: models.WorkItemInventoryFileSync, InventoryID: &inventory.ID}
		items[name+" run"] = &models.WorkItem{Kind: models.WorkItemConfigurationSnapshot, RunID: &run.ID}
		t.Cleanup(func() {
			f.db.Where("id = ?", run.ID).Delete(&models.Run{})
			f.db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
			f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
			f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
			f.db.Where("id = ?", project.ID).Delete(&models.Project{})
		})
	}
	orgInventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "inv-org" + f.sfx}
	create(orgInventory)
	gone := uuid.New()
	items["organization inventory"] = &models.WorkItem{Kind: models.WorkItemInventoryFileSync, InventoryID: &orgInventory.ID}
	items["deleted inventory"] = &models.WorkItem{Kind: models.WorkItemInventoryFileSync, InventoryID: &gone}
	module := uuid.New()
	items["module tag"] = &models.WorkItem{Kind: models.WorkItemModuleTagSnapshot, ModuleID: &module, RequestedRef: "v1"}
	for _, item := range items {
		item.OrganizationID, item.TriggeredBy, item.Output = f.orgA.ID, "manual", "output"
		create(item)
		itemIDs = append(itemIDs, item.ID)
	}
	t.Cleanup(func() {
		f.db.Where("id IN ?", itemIDs).Delete(&models.WorkItem{})
		f.db.Where("id = ?", orgInventory.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", grant.ID).Delete(&models.TeamProjectAccess{})
	})

	h := NewWorkItemHandler(repository.NewOrganizationRepository(f.db), repository.NewWorkItemRepository(f.db), f.authSvc, newProviderRBAC(f.db))
	r := platformAdminRouter()
	r.GET("/api/v2/organizations/:name/work-items", h.List)
	r.GET("/api/v2/work-items/:id", h.Get)

	for _, tc := range []struct {
		name string
		as   *models.User
		want []string
	}{
		{"a team with one project", f.member, []string{"readable playbook", "readable inventory", "readable run", "module tag"}},
		{"an owner", f.owner, []string{
			"readable playbook", "readable inventory", "readable run", "closed playbook", "closed inventory", "closed run",
			"organization inventory", "deleted inventory", "module tag",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/organizations/"+f.orgA.Name+"/work-items?page%5Bsize%5D=100", browserAs(tc.as), "")
			var list struct {
				Data []struct{ ID string } `json:"data"`
				Meta struct {
					Pagination struct {
						TotalCount int `json:"total-count"`
					} `json:"pagination"`
				} `json:"meta"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
			}
			if len(list.Data) != len(tc.want) || list.Meta.Pagination.TotalCount != len(tc.want) {
				t.Errorf("listed %d with total %d, want %d", len(list.Data), list.Meta.Pagination.TotalCount, len(tc.want))
			}
			for name, item := range items {
				want := slices.Contains(tc.want, name)
				if listed := slices.ContainsFunc(list.Data, func(d struct{ ID string }) bool { return d.ID == item.ID }); listed != want {
					t.Errorf("%s listed = %v, want %v", name, listed, want)
				}
				code := http.StatusNotFound
				if want {
					code = http.StatusOK
				}
				if rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/work-items/"+item.ID, browserAs(tc.as), ""); rec.Code != code {
					t.Errorf("read of %s = %d, want %d", name, rec.Code, code)
				}
			}
		})
	}

	// A scoped token reads what its team or project does, whoever minted it, and a team without
	// access gets an empty list.
	empty := f.team(t, f.orgA, "empty-"+f.sfx)
	viewers := f.team(t, f.orgA, "viewers-"+f.sfx)
	orgAccess := &models.TeamOrganizationAccess{ID: uuid.New(), TeamID: viewers.ID, ReadAnsible: true}
	create(orgAccess)
	t.Cleanup(func() { f.db.Where("id = ?", orgAccess.ID).Delete(&models.TeamOrganizationAccess{}) })
	token := func(scope string, team *models.Team) *models.APIKey {
		key := &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &f.orgA.ID, UserID: &f.owner.ID, Scopes: models.StringArray{scope}}
		if team != nil {
			key.IsTeamToken, key.TeamID = true, &team.ID
		}
		return key
	}
	for _, tc := range []struct {
		name string
		key  *models.APIKey
		want []string
	}{
		{"a project key", token("project:"+readable.ID.String()+":read", nil), []string{"readable playbook", "readable inventory", "readable run", "module tag"}},
		{"a team token", token("team:"+readers.ID.String()+":read", readers), []string{"readable playbook", "readable inventory", "readable run", "module tag"}},
		{"a team token without access", token("team:"+empty.ID.String()+":read", empty), []string{"module tag"}},
		{"a team token with organization Ansible read", token("team:"+viewers.ID.String()+":read", viewers), []string{
			"readable playbook", "readable inventory", "closed playbook", "closed inventory", "organization inventory", "module tag",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			for page := range len(tc.want) + 1 {
				req := httptest.NewRequestWithContext(scopedContext(t, tc.key), http.MethodGet,
					"/api/v2/organizations/"+f.orgA.Name+"/work-items?page%5Bsize%5D=1&page%5Bnumber%5D="+strconv.Itoa(page+1), nil)
				req.Header.Set("X-Test-User", f.owner.ID.String())
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				var list struct {
					Data []struct{ ID string } `json:"data"`
					Meta struct {
						Pagination struct {
							TotalCount int `json:"total-count"`
						} `json:"pagination"`
					} `json:"meta"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
					t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
				}
				if list.Meta.Pagination.TotalCount != len(tc.want) {
					t.Fatalf("total = %d, want %d", list.Meta.Pagination.TotalCount, len(tc.want))
				}
				if page == len(tc.want) {
					if len(list.Data) != 0 {
						t.Errorf("the page after the last holds %d items", len(list.Data))
					}
					continue
				}
				if len(list.Data) != 1 || !slices.ContainsFunc(tc.want, func(name string) bool { return items[name].ID == list.Data[0].ID }) {
					t.Fatalf("page %d = %+v, want one of %v", page+1, list.Data, tc.want)
				}
				if seen[list.Data[0].ID] {
					t.Errorf("page %d repeats an item", page+1)
				}
				seen[list.Data[0].ID] = true
			}
		})
	}

	// Nothing readable is an empty list, not an absent one.
	outside := f.team(t, f.orgB, "empty-"+f.sfx)
	key := &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &f.orgB.ID, UserID: &f.owner.ID, IsTeamToken: true, TeamID: &outside.ID, Scopes: models.StringArray{"team:" + outside.ID.String() + ":read"}}
	hidden := &models.WorkItem{OrganizationID: f.orgB.ID, Kind: models.WorkItemPlaybookSnapshot, PlaybookID: &gone, TriggeredBy: "manual"}
	create(hidden)
	t.Cleanup(func() { f.db.Where("id = ?", hidden.ID).Delete(&models.WorkItem{}) })
	req := httptest.NewRequestWithContext(scopedContext(t, key), http.MethodGet, "/api/v2/organizations/"+f.orgB.Name+"/work-items", nil)
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, `"data":[]`) || !strings.Contains(body, `"total-count":0`) {
		t.Errorf("a list with nothing readable = %d %s, want an empty one", rec.Code, body)
	}
}
