// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the API shows of the variables and the nesting a sync set (#1478, AC-08): a read-only
// attribute beside the editable variables, and the parent a group has from its sync.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row belongs to the
// fixture's inventories, which its cleanup removes. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestSyncedVariables

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

type syncedResource struct {
	ID         string `json:"id"`
	Attributes struct {
		Name            string         `json:"name"`
		Variables       map[string]any `json:"variables"`
		SyncedVariables map[string]any `json:"synced-variables"`
	} `json:"attributes"`
	Relationships struct {
		Parent   *struct{ Data struct{ ID string } }
		Children struct{ Data []struct{ ID string } }
	} `json:"relationships"`
}

func (r syncedResource) parent() string {
	if r.Relationships.Parent == nil {
		return ""
	}
	return r.Relationships.Parent.Data.ID
}

func setupSyncedVariables(t *testing.T) *fileWinsRoutesFixture {
	t.Helper()
	f := setupFileWinsRoutes(t)
	orgs := repository.NewOrganizationRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	inventories := ansiblesvc.NewInventoryService(f.repo, orgs)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	rbacService := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects)
	handler := NewInventoryHandler(inventories, f.repo, orgs, projects, authService, rbacService, nil, nil, repository.NewVCSConnectionRepository(f.db))
	f.router.GET("/api/v2/ansible/inventories/:id/groups", NewGroupHandler(inventories, f.repo, authService, rbacService).List)
	f.router.GET("/api/v2/organizations/:name/ansible/inventories", handler.List)
	f.router.GET("/api/v2/ansible/inventories/:id", handler.Get)
	f.router.PATCH("/api/v2/ansible/inventories/:id", handler.Update)
	return f
}

// request sends one request and decodes the resource or the resources it answers with.
func (f *fileWinsRoutesFixture) request(t *testing.T, method, path, body string) []syncedResource {
	t.Helper()
	code, raw := f.send(t, method, path, body)
	if code != http.StatusOK {
		t.Fatalf("%s %s = %d, want 200 (%s)", method, path, code, raw)
	}
	var many struct{ Data []syncedResource }
	if json.Unmarshal(raw, &many) == nil {
		return many.Data
	}
	var one struct{ Data syncedResource }
	if err := json.Unmarshal(raw, &one); err != nil {
		t.Fatalf("decoding %s %s: %v\n%s", method, path, err, raw)
	}
	return []syncedResource{one.Data}
}

func resourceNamed(t *testing.T, resources []syncedResource, name string) syncedResource {
	t.Helper()
	i := slices.IndexFunc(resources, func(r syncedResource) bool { return r.Attributes.Name == name })
	if i < 0 {
		t.Fatalf("no resource named %s among %d", name, len(resources))
	}
	return resources[i]
}

const syncedFile = `{"_meta": {"hostvars": {}},
	"all": {"children": ["ungrouped", "site", "public"], "vars": {"region": "synced"}},
	"ungrouped": {"hosts": ["loner"], "vars": {"lonely": true}},
	"site": {"children": ["web", "both"], "vars": {"tier": "site"}},
	"public": {"children": ["both"]},
	"web": {"hosts": ["web-1"], "vars": {"port": 80}},
	"both": {"hosts": ["web-1"]}}`

func TestSyncedVariables_AreShownBesideTheEditableOnes(t *testing.T) {
	f := setupSyncedVariables(t)
	f.syncFile(t, syncedFile)
	groupsPath := "/api/v2/ansible/inventories/" + f.vcs.id.String() + "/groups?page[size]=100"
	listed := f.request(t, http.MethodGet, groupsPath, "")
	site, web, both := resourceNamed(t, listed, "site"), resourceNamed(t, listed, "web"), resourceNamed(t, listed, "both")

	for name, want := range map[string]map[string]any{
		"site": {"tier": "site"}, "web": {"port": float64(80)}, "ungrouped": {"lonely": true}, "both": {}, "public": {},
	} {
		fromList := resourceNamed(t, listed, name)
		fromGet := f.request(t, http.MethodGet, "/api/v2/ansible/groups/"+fromList.ID, "")[0]
		if !reflect.DeepEqual(fromGet, fromList) {
			t.Errorf("the list shows %+v and the group itself %+v", fromList, fromGet)
		}
		if got := fromList.Attributes.SyncedVariables; got == nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s has the synced variables %v, want %v", name, got, want)
		}
		if len(fromList.Attributes.Variables) != 0 {
			t.Errorf("%s shows the synced variables as editable: %v", name, fromList.Attributes.Variables)
		}
	}
	if web.parent() != site.ID {
		t.Errorf("web hangs under %q, want its synced parent %s", web.parent(), site.ID)
	}
	if both.parent() != "" {
		t.Errorf("both, nested under two groups, hangs under %q, want none", both.parent())
	}
	children := make([]string, 0, 2)
	for _, child := range site.Relationships.Children.Data {
		children = append(children, child.ID)
	}
	slices.Sort(children)
	want := []string{web.ID, both.ID}
	slices.Sort(want)
	if !slices.Equal(children, want) {
		t.Errorf("site lists the children %v, want %v", children, want)
	}

	inventoryPath := "/api/v2/ansible/inventories/" + f.vcs.id.String()
	own := f.request(t, http.MethodGet, inventoryPath, "")[0]
	inList := resourceNamed(t, f.request(t, http.MethodGet, "/api/v2/organizations/"+f.orgName+"/ansible/inventories?page[size]=100", ""), own.Attributes.Name)
	for from, got := range map[string]syncedResource{"the inventory": own, "the list": inList} {
		if !reflect.DeepEqual(got.Attributes.SyncedVariables, map[string]any{"region": "synced"}) || len(got.Attributes.Variables) != 0 {
			t.Errorf("%s shows the synced variables %v and the editable %v", from, got.Attributes.SyncedVariables, got.Attributes.Variables)
		}
	}
	static := f.request(t, http.MethodGet, "/api/v2/ansible/inventories/"+f.static.id.String(), "")[0]
	if got := static.Attributes.SyncedVariables; got == nil || len(got) != 0 {
		t.Errorf("an inventory no sync wrote shows the synced variables %v, want an empty object", got)
	}
}

func TestSyncedVariables_AWriteIsIgnored(t *testing.T) {
	f := setupSyncedVariables(t)
	f.syncFile(t, syncedFile)
	web := f.groupByName(t, "web")
	sent := map[string]any{"synced-variables": map[string]any{"port": "written"}, "variables": map[string]any{"mine": "hand"}}
	for name, c := range map[string]struct {
		path, kind string
		synced     map[string]any
	}{
		"group":     {"/api/v2/ansible/groups/" + web.ID.String(), "ansible-groups", map[string]any{"port": float64(80)}},
		"inventory": {"/api/v2/ansible/inventories/" + f.vcs.id.String(), "ansible-inventories", map[string]any{"region": "synced"}},
	} {
		t.Run(name, func(t *testing.T) {
			patched := f.request(t, http.MethodPatch, c.path, neighbourDocument(t, c.kind, sent, nil, nil))[0]
			read := f.request(t, http.MethodGet, c.path, "")[0]
			for from, got := range map[string]syncedResource{"the answer": patched, "a read": read} {
				if !reflect.DeepEqual(got.Attributes.SyncedVariables, c.synced) {
					t.Errorf("%s shows the synced variables %v, want %v", from, got.Attributes.SyncedVariables, c.synced)
				}
				if !reflect.DeepEqual(got.Attributes.Variables, map[string]any{"mine": "hand"}) {
					t.Errorf("%s shows the variables %v, want the written ones", from, got.Attributes.Variables)
				}
			}
		})
	}
}

// A client that sends back the parent it read changes nothing, also where a move is refused. A parent
// set by hand is shown before the synced one.
func TestSyncedVariables_TheSyncedParent(t *testing.T) {
	f := setupSyncedVariables(t)
	f.syncFile(t, syncedFile)
	web, site := f.groupByName(t, "web"), f.groupByName(t, "site")
	path := "/api/v2/ansible/groups/" + web.ID.String()
	got := f.request(t, http.MethodPatch, path, groupDoc(t, map[string]any{"description": "noted"}, site.ID.String()))[0]
	if got.parent() != site.ID.String() {
		t.Errorf("the answer shows the parent %q, want %s", got.parent(), site.ID)
	}
	if stored := f.groupByName(t, "web"); stored.ParentID != nil || stored.Description != "noted" {
		t.Errorf("the group is stored with parent %v and description %q, want no parent of its own", stored.ParentID, stored.Description)
	}
	code, body := f.send(t, http.MethodPatch, path, groupDoc(t, map[string]any{}, f.groupByName(t, "public").ID.String()))
	assertRefusal(t, code, body, vcsRefusal)

	dynamic := f.dynamic
	if err := f.repo.ReplaceSyncedLevels(dynamic.id, nil, []models.AnsibleInventorySyncedLevel{
		{Level: models.InventoryLevelGroup, GroupID: &dynamic.loose.ID, ChildGroupIDs: []uuid.UUID{dynamic.group.ID}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.request(t, http.MethodGet, "/api/v2/ansible/groups/"+dynamic.group.ID.String(), "")[0]; got.parent() != dynamic.parent.ID.String() {
		t.Errorf("the group shows the parent %q, want the one set by hand", got.parent())
	}
}
