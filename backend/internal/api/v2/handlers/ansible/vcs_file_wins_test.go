// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A VCS inventory takes its hosts and groups from its repository file (#1148, owner decision of
// 2026-11-18): its file sync matches rows by name, overwrites a kept host's hostname and variables,
// and prunes every row the file does not list and no dynamic source owns. Every route that would
// add a host or group by hand, attach a host to a group, move a group, rename a host or group, or
// change a host's hostname or variables answers 409 in the JSON:API error envelope and writes
// nothing, for unowned and source-owned rows alike. The edits a sync keeps and the deletes stay
// open, an update that resends the stored values is not a change, and the other inventory types
// keep their answers.
//
// Every request is sent by an owner of the organization. Gated behind `integration`; skips unless
// $TEST_DATABASE_URL is set. Cleanup is strictly row-scoped (the database may be live). Run with:
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestVCSFileWins_'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// vcsRefusal is the sentence a VCS inventory answers with, written out so the test pins it.
const vcsRefusal = "VCS inventories take their hosts and groups from their repository file: change them in the file and sync instead of editing them by hand"

// constructedRefusal is the sentence a constructed inventory answers with.
const constructedRefusal = "constructed inventories are built from their inputs and rules: their hosts and groups cannot be added, attached or moved by hand"

// fileWinsInventory is one inventory and its rows: host is a member of group, group hangs under
// parent, loose has no parent and no members, and legacy hangs under a group of another inventory,
// as a row written before the parent rule could. On the VCS inventory, ownedHost is a member of
// ownedGroup, both owned by a dynamic source, ownedGroup hanging under parent.
type fileWinsInventory struct {
	id                           uuid.UUID
	host                         *models.AnsibleInventoryHost
	group, parent, loose, legacy *models.AnsibleInventoryGroup
	ownedHost                    *models.AnsibleInventoryHost
	ownedGroup                   *models.AnsibleInventoryGroup
}

type fileWinsRoutesFixture struct {
	*neighbourScopeFixture
	router *gin.Engine
	repo   *repository.AnsibleInventoryRepository
	sfx    string
	orgID  uuid.UUID

	vcs, static, dynamic, constructed fileWinsInventory
	// foreign is a group of another inventory of the organization.
	foreign *models.AnsibleInventoryGroup
}

func setupFileWinsRoutes(t *testing.T) *fileWinsRoutesFixture {
	t.Helper()
	base := setupNeighbourScope(t)
	db := base.db
	// The legacy parents below are what migrateCrossInventoryLinks clears.
	testschema.HoldMigrations(t, db)
	f := &fileWinsRoutesFixture{neighbourScopeFixture: base, sfx: uuid.NewString()[:8], repo: repository.NewAnsibleInventoryRepository(db)}
	var org models.Organization
	if err := db.First(&org, "name = ?", base.orgName).Error; err != nil {
		t.Fatalf("reading the organization: %v", err)
	}
	f.orgID = org.ID

	inventory := func(kind models.InventoryType) uuid.UUID {
		t.Helper()
		inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "filewins-" + string(kind) + "-" + f.sfx, Type: kind}
		if err := db.Create(inv).Error; err != nil {
			t.Fatalf("seeding the %s inventory: %v", kind, err)
		}
		return inv.ID
	}
	vcsID, dynamicID, constructedID := inventory(models.InventoryTypeVCS), inventory(models.InventoryTypeDynamic), inventory(models.InventoryTypeConstructed)
	other, err := uuid.Parse(base.inventory2)
	if err != nil {
		t.Fatalf("parsing the second inventory: %v", err)
	}
	// Registered after the shared fixture's cleanup, so it runs before it: the rows of every
	// inventory this test writes to go first, then the inventories it created.
	created := []uuid.UUID{vcsID, dynamicID, constructedID}
	inventoryIDs := append([]uuid.UUID{base.inventory, other}, created...)
	t.Cleanup(func() {
		hostIDs := db.Model(&models.AnsibleInventoryHost{}).Select("id").Where("inventory_id IN ?", inventoryIDs)
		db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id IN (?)", hostIDs)
		db.Where("inventory_id IN ?", inventoryIDs).Delete(&models.AnsibleInventoryHost{})
		db.Model(&models.AnsibleInventoryGroup{}).Where("inventory_id IN ?", inventoryIDs).Update("parent_id", nil)
		db.Where("inventory_id IN ?", inventoryIDs).Delete(&models.AnsibleInventoryGroup{})
		db.Where("inventory_id IN ?", created).Delete(&models.AnsibleInventorySource{})
		db.Where("id IN ?", created).Delete(&models.AnsibleInventory{})
	})

	f.foreign = &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: other, Name: "x-" + f.sfx}
	f.create(t, f.foreign)

	shape := func(id uuid.UUID) fileWinsInventory {
		t.Helper()
		s := fileWinsInventory{
			id:     id,
			host:   &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: id, Name: "h1-" + f.sfx, Hostname: "10.0.0.1", Enabled: true, Variables: models.InventoryVariables{"a": 1}},
			parent: &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "p1-" + f.sfx},
			loose:  &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "g2-" + f.sfx},
			legacy: &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "lg-" + f.sfx},
		}
		s.group = &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "g1-" + f.sfx, ParentID: &s.parent.ID}
		f.create(t, s.host, s.parent, s.group, s.loose, s.legacy)
		f.link(t, s.host.ID, s.group.ID)
		// A parent in another inventory is refused by the service, so it is written by SQL.
		if err := db.Exec("UPDATE ansible_inventory_groups SET parent_id = ? WHERE id = ?", f.foreign.ID, s.legacy.ID).Error; err != nil {
			t.Fatalf("seeding the legacy parent: %v", err)
		}
		s.legacy.ParentID = &f.foreign.ID
		return s
	}
	f.vcs, f.static, f.dynamic, f.constructed = shape(vcsID), shape(base.inventory), shape(dynamicID), shape(constructedID)

	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: vcsID, Name: "filewins-src-" + f.sfx, Type: models.InventorySourceTypeCustom, Status: models.InventorySourceStatusNeverSynced}
	f.create(t, source)
	f.vcs.ownedHost = &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: vcsID, Name: "sh-" + f.sfx, Hostname: "10.0.0.2", Enabled: true, Variables: models.InventoryVariables{"b": 2}, SourceID: &source.ID}
	f.vcs.ownedGroup = &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: vcsID, Name: "sg-" + f.sfx, ParentID: &f.vcs.parent.ID, SourceID: &source.ID}
	f.create(t, f.vcs.ownedHost, f.vcs.ownedGroup)
	f.link(t, f.vcs.ownedHost.ID, f.vcs.ownedGroup.ID)

	orgRepo := repository.NewOrganizationRepository(db)
	inventories := ansiblesvc.NewInventoryService(f.repo, orgRepo)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	hosts := NewHostHandler(inventories, f.repo, authService, rbacService)
	groups := NewGroupHandler(inventories, f.repo, authService, rbacService)
	sources := NewInventorySourceHandler(
		ansiblesvc.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(db), f.repo, repository.NewAnsibleCredentialRepository(db), nil),
		inventories, authService, rbacService, nil,
	)

	router := storedAsSentRouter()
	router.POST("/api/v2/ansible/inventories/:id/hosts", hosts.Create)
	router.POST("/api/v2/ansible/inventories/:id/groups", groups.Create)
	router.GET("/api/v2/ansible/hosts/:id", hosts.Get)
	router.PATCH("/api/v2/ansible/hosts/:id", hosts.Update)
	router.DELETE("/api/v2/ansible/hosts/:id", hosts.Delete)
	router.POST("/api/v2/ansible/hosts/:id/groups/:group_id", hosts.AddToGroup)
	router.DELETE("/api/v2/ansible/hosts/:id/groups/:group_id", hosts.RemoveFromGroup)
	router.GET("/api/v2/ansible/groups/:id", groups.Get)
	router.PATCH("/api/v2/ansible/groups/:id", groups.Update)
	router.DELETE("/api/v2/ansible/groups/:id", groups.Delete)
	router.POST("/api/v2/ansible/inventories/:id/sources", sources.Create)
	f.router = router
	return f
}

func (f *fileWinsRoutesFixture) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

func (f *fileWinsRoutesFixture) link(t *testing.T, host, group uuid.UUID) {
	t.Helper()
	if err := f.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", host, group).Error; err != nil {
		t.Fatalf("seeding a membership: %v", err)
	}
}

func (f *fileWinsRoutesFixture) send(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return storedAsSentCall(t, f.router, method, path, f.member, body)
}

// snapshot is the complete persisted state of one inventory, read by SQL as to_jsonb text so JSONB
// numbers keep their stored precision: the inventory row, every column of every host and group,
// every membership of its hosts and every source.
func (f *fileWinsRoutesFixture) snapshot(t *testing.T, inventory uuid.UUID) string {
	t.Helper()
	var parts []string
	for _, q := range []string{
		"SELECT to_jsonb(i)::text FROM ansible_inventories i WHERE i.id = ?",
		"SELECT to_jsonb(h)::text FROM ansible_inventory_hosts h WHERE h.inventory_id = ? ORDER BY h.id",
		"SELECT to_jsonb(g)::text FROM ansible_inventory_groups g WHERE g.inventory_id = ? ORDER BY g.id",
		`SELECT to_jsonb(m)::text FROM ansible_inventory_host_groups m JOIN ansible_inventory_hosts h ON h.id = m.ansible_inventory_host_id
		 WHERE h.inventory_id = ? ORDER BY m.ansible_inventory_host_id, m.ansible_inventory_group_id`,
		"SELECT to_jsonb(s)::text FROM ansible_inventory_sources s WHERE s.inventory_id = ? ORDER BY s.id",
	} {
		var rows []string
		if err := f.db.Raw(q, inventory).Scan(&rows).Error; err != nil {
			t.Fatalf("reading the snapshot with %q: %v", q, err)
		}
		parts = append(parts, strings.Join(rows, "\n"))
	}
	return strings.Join(parts, "\n--\n")
}

// links counts the join rows between a host and a group.
func (f *fileWinsRoutesFixture) links(t *testing.T, host, group uuid.UUID) int64 {
	t.Helper()
	return f.rows(t, "SELECT count(*) FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id = ? AND ansible_inventory_group_id = ?", host, group)
}

// resource is a JSON:API resource of a response, its attributes and its parent relationship.
type fileWinsResource struct {
	ID            string         `json:"id"`
	Attributes    map[string]any `json:"attributes"`
	Relationships struct {
		Parent *struct {
			Data *struct {
				ID string `json:"id"`
			} `json:"data"`
		} `json:"parent"`
	} `json:"relationships"`
}

func (r fileWinsResource) parent() string {
	if r.Relationships.Parent == nil || r.Relationships.Parent.Data == nil {
		return ""
	}
	return r.Relationships.Parent.Data.ID
}

// get reads one host or group through the API.
func (f *fileWinsRoutesFixture) get(t *testing.T, path string) fileWinsResource {
	t.Helper()
	code, body := f.send(t, http.MethodGet, path, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (%s)", path, code, body)
	}
	var doc struct {
		Data fileWinsResource `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding GET %s: %v\n%s", path, err, body)
	}
	return doc.Data
}

// assertRefusal checks a 409 in the JSON:API error envelope with exactly the given detail.
func assertRefusal(t *testing.T, code int, body []byte, detail string) {
	t.Helper()
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409 (%s)", code, body)
		return
	}
	var doc struct {
		Errors []struct {
			Status string `json:"status"`
			Title  string `json:"title"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the error document: %v\n%s", err, body)
	}
	if len(doc.Errors) != 1 {
		t.Fatalf("got %d errors, want 1: %s", len(doc.Errors), body)
	}
	if got := doc.Errors[0]; got.Status != "409" || got.Title != "Conflict" || got.Detail != detail {
		t.Errorf("error = %+v, want status 409, title Conflict, detail %q", got, detail)
	}
}

func hostDoc(t *testing.T, attrs map[string]any) string {
	t.Helper()
	return neighbourDocument(t, "ansible-hosts", attrs, nil, nil)
}

func groupDoc(t *testing.T, attrs map[string]any, parent string) string {
	t.Helper()
	var toOne map[string]string
	if parent != "" {
		toOne = map[string]string{"parent": parent}
	}
	return neighbourDocument(t, "ansible-groups", attrs, toOne, nil)
}

// fileWinsRequest is one HTTP request against an inventory's rows.
type fileWinsRequest struct {
	name string
	send func() (int, []byte)
}

// collectionCreates are the two creates, each by a name no row of the inventory has, so a refusal
// can be checked by looking the name up afterwards.
func (f *fileWinsRoutesFixture) collectionCreates(t *testing.T, s fileWinsInventory) map[string]string {
	t.Helper()
	return map[string]string{
		"ansible_inventory_hosts":  "byhand-host-" + uuid.NewString()[:8],
		"ansible_inventory_groups": "byhand-group-" + uuid.NewString()[:8],
	}
}

// rowWrites are the AC-01 and AC-02 requests that target an existing host, group or link.
func (f *fileWinsRoutesFixture) rowWrites(t *testing.T, s fileWinsInventory, host *models.AnsibleInventoryHost, group *models.AnsibleInventoryGroup) []fileWinsRequest {
	t.Helper()
	hostPath := "/api/v2/ansible/hosts/" + host.ID.String()
	groupPath := "/api/v2/ansible/groups/" + group.ID.String()
	patchHost := func(attrs map[string]any) func() (int, []byte) {
		return func() (int, []byte) { return f.send(t, http.MethodPatch, hostPath, hostDoc(t, attrs)) }
	}
	patchGroup := func(attrs map[string]any, parent string) func() (int, []byte) {
		return func() (int, []byte) { return f.send(t, http.MethodPatch, groupPath, groupDoc(t, attrs, parent)) }
	}
	return []fileWinsRequest{
		{"attaching a host to a group it is not in", func() (int, []byte) {
			return f.send(t, http.MethodPost, hostPath+"/groups/"+s.loose.ID.String(), "")
		}},
		{"attaching a host to a group it is already in", func() (int, []byte) {
			return f.send(t, http.MethodPost, hostPath+"/groups/"+group.ID.String(), "")
		}},
		{"moving a group to another group", patchGroup(map[string]any{}, s.loose.ID.String())},
		{"moving a group under a group of another inventory", patchGroup(map[string]any{}, f.foreign.ID.String())},
		{"moving a group under a group that does not exist", patchGroup(map[string]any{}, uuid.NewString())},
		{"renaming a host", patchHost(map[string]any{"name": "renamed-" + f.sfx})},
		{"changing a host's hostname", patchHost(map[string]any{"hostname": "10.9.9.9"})},
		{"changing a host's variables", patchHost(map[string]any{"variables": map[string]any{"changed": true}})},
		{"renaming a host with a new description, port and enabled", patchHost(map[string]any{"name": "renamed-" + f.sfx, "description": "new", "port": 2222, "enabled": false})},
		{"renaming a group", patchGroup(map[string]any{"name": "renamed-" + f.sfx}, "")},
		{"renaming a group with a new description and variables", patchGroup(map[string]any{"name": "renamed-" + f.sfx, "description": "new", "variables": map[string]any{"z": 1}}, "")},
	}
}

func TestVCSFileWins_HandWritesAreRefused(t *testing.T) {
	f := setupFileWinsRoutes(t)
	s := f.vcs
	for table, name := range f.collectionCreates(t, s) {
		t.Run("creating "+table, func(t *testing.T) {
			before := f.snapshot(t, s.id)
			path, doc := "/api/v2/ansible/inventories/"+s.id.String()+"/hosts", hostDoc(t, map[string]any{"name": name, "hostname": "10.0.0.9"})
			if table == "ansible_inventory_groups" {
				path, doc = "/api/v2/ansible/inventories/"+s.id.String()+"/groups", groupDoc(t, map[string]any{"name": name}, "")
			}
			code, body := f.send(t, http.MethodPost, path, doc)
			assertRefusal(t, code, body, vcsRefusal)
			if n := f.rows(t, "SELECT count(*) FROM "+table+" WHERE inventory_id = ? AND name = ?", s.id, name); n != 0 {
				t.Errorf("%d rows named %s exist, want none", n, name)
			}
			if after := f.snapshot(t, s.id); after != before {
				t.Errorf("the inventory changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
	requests := []fileWinsRequest{{"renaming a group that resends a parent in another inventory", func() (int, []byte) {
		return f.send(t, http.MethodPatch, "/api/v2/ansible/groups/"+s.legacy.ID.String(), groupDoc(t, map[string]any{"name": "renamed-" + f.sfx}, f.foreign.ID.String()))
	}}}
	for owner, rows := range map[string]struct {
		host  *models.AnsibleInventoryHost
		group *models.AnsibleInventoryGroup
	}{"unowned": {s.host, s.group}, "source-owned": {s.ownedHost, s.ownedGroup}} {
		for _, r := range f.rowWrites(t, s, rows.host, rows.group) {
			requests = append(requests, fileWinsRequest{owner + ": " + r.name, r.send})
		}
	}
	for _, r := range requests {
		t.Run(r.name, func(t *testing.T) {
			before := f.snapshot(t, s.id)
			code, body := r.send()
			assertRefusal(t, code, body, vcsRefusal)
			if after := f.snapshot(t, s.id); after != before {
				t.Errorf("the inventory changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
	f.assertAttachNotFound(t, s)
	f.assertAttachRaceIsRefused(t, s)
}

// assertAttachRaceIsRefused deletes the group of an attach right after the route's authorization has
// loaded it, before the service runs. The refusal depends only on the host's inventory, so the
// attach answers the VCS 409, and the refused request writes nothing: the inventory reads as it did
// right after the test's delete, with the group and its links still absent.
func (f *fileWinsRoutesFixture) assertAttachRaceIsRefused(t *testing.T, s fileWinsInventory) {
	t.Helper()
	victim := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: s.id, Name: "race-" + f.sfx}
	f.create(t, victim)
	var armed atomic.Bool
	var afterDelete string
	name := "filewins:delete_after_authorization_" + victim.ID.String()
	if err := f.db.Callback().Query().After("gorm:after_query").Register(name, func(tx *gorm.DB) {
		// The authorization loads the group with its preloads; the host's own group preload and the
		// group's child preload are separate statements without preloads of their own.
		if tx.Statement.Table != "ansible_inventory_groups" || len(tx.Statement.Preloads) == 0 || !armed.CompareAndSwap(true, false) {
			return
		}
		db := f.db.Session(&gorm.Session{NewDB: true})
		if err := db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_group_id = ?", victim.ID).Error; err != nil {
			t.Errorf("deleting the group's links: %v", err)
		}
		if err := db.Exec("DELETE FROM ansible_inventory_groups WHERE id = ?", victim.ID).Error; err != nil {
			t.Errorf("deleting the group: %v", err)
		}
		afterDelete = f.snapshot(t, s.id)
	}); err != nil {
		t.Fatalf("registering the delete callback: %v", err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(name) })

	armed.Store(true)
	code, body := f.send(t, http.MethodPost, "/api/v2/ansible/hosts/"+s.host.ID.String()+"/groups/"+victim.ID.String(), "")
	armed.Store(false)
	if afterDelete == "" {
		t.Fatal("the group was not deleted after the authorization loaded it")
	}
	assertRefusal(t, code, body, vcsRefusal)
	if now := f.snapshot(t, s.id); now != afterDelete {
		t.Errorf("the refused attach changed the inventory:\nafter the delete:\n%s\nafter the request:\n%s", afterDelete, now)
	}
	if n := f.rows(t, "SELECT count(*) FROM ansible_inventory_groups WHERE id = ?", victim.ID); n != 0 {
		t.Errorf("the deleted group is back: %d rows", n)
	}
}

// assertAttachNotFound holds an attach that names a host or group the route's authorization does
// not find in the inventory to 404, with nothing written.
func (f *fileWinsRoutesFixture) assertAttachNotFound(t *testing.T, s fileWinsInventory) {
	t.Helper()
	for name, path := range map[string]string{
		"attaching a host to a group of another inventory": "/api/v2/ansible/hosts/" + s.host.ID.String() + "/groups/" + f.foreign.ID.String(),
		"attaching a host to a group that does not exist":  "/api/v2/ansible/hosts/" + s.host.ID.String() + "/groups/" + uuid.NewString(),
		"attaching a host that does not exist to a group":  "/api/v2/ansible/hosts/" + uuid.NewString() + "/groups/" + s.loose.ID.String(),
	} {
		t.Run(name, func(t *testing.T) {
			before := f.snapshot(t, s.id)
			if code, body := f.send(t, http.MethodPost, path, ""); code != http.StatusNotFound {
				t.Errorf("status = %d, want 404 (%s)", code, body)
			}
			if after := f.snapshot(t, s.id); after != before {
				t.Errorf("the inventory changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// syncFile completes a file sync of the VCS inventory with the inventory the engine printed.
func (f *fileWinsRoutesFixture) syncFile(t *testing.T, raw string) {
	t.Helper()
	var output map[string]any
	if err := json.Unmarshal([]byte(raw), &output); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	if _, err := ansiblesvc.ProcessInventoryOutput(f.repo, f.vcs.id, output); err != nil {
		t.Fatalf("syncing the file: %v", err)
	}
}

func (f *fileWinsRoutesFixture) hostByName(t *testing.T, name string) *models.AnsibleInventoryHost {
	t.Helper()
	host, err := f.repo.GetHostByInventoryAndName(f.vcs.id, name)
	if err != nil {
		t.Fatalf("reading host %s: %v", name, err)
	}
	return host
}

func (f *fileWinsRoutesFixture) groupByName(t *testing.T, name string) *models.AnsibleInventoryGroup {
	t.Helper()
	group, err := f.repo.GetGroupByInventoryAndName(f.vcs.id, name)
	if err != nil {
		t.Fatalf("reading group %s: %v", name, err)
	}
	return group
}

func TestVCSFileWins_EditsTheSyncKeepsAreAccepted(t *testing.T) {
	f := setupFileWinsRoutes(t)
	s := f.vcs
	hostPath := "/api/v2/ansible/hosts/" + s.host.ID.String()
	groupPath := "/api/v2/ansible/groups/" + s.group.ID.String()

	for name, attrs := range map[string]map[string]any{
		"enabling and disabling a host": {"enabled": false},
		"describing a host":             {"description": "described"},
		"changing a host's port":        {"port": 2200},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, attrs))
			if code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (%s)", code, body)
			}
			got := f.get(t, hostPath).Attributes
			for attr, want := range attrs {
				if gotJSON, wantJSON := mustJSON(t, got[attr]), mustJSON(t, want); gotJSON != wantJSON {
					t.Errorf("%s reads %s, want %s", attr, gotJSON, wantJSON)
				}
			}
		})
	}

	t.Run("resending the stored name, hostname and variables with a new description", func(t *testing.T) {
		stored := f.get(t, hostPath).Attributes
		code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, map[string]any{
			"name": stored["name"], "hostname": stored["hostname"], "variables": stored["variables"], "description": "resent",
		}))
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", code, body)
		}
		got := f.get(t, hostPath).Attributes
		if got["description"] != "resent" || got["name"] != stored["name"] || got["hostname"] != stored["hostname"] || mustJSON(t, got["variables"]) != mustJSON(t, stored["variables"]) {
			t.Errorf("the host reads %v, want the stored name, hostname and variables with description resent", got)
		}
	})

	t.Run("resending the stored name and parent with a new description and variables", func(t *testing.T) {
		code, body := f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{
			"name": s.group.Name, "description": "resent", "variables": map[string]any{"k": "v"},
		}, s.parent.ID.String()))
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", code, body)
		}
		got := f.get(t, groupPath)
		if got.Attributes["name"] != s.group.Name || got.Attributes["description"] != "resent" || mustJSON(t, got.Attributes["variables"]) != `{"k":"v"}` || got.parent() != s.parent.ID.String() {
			t.Errorf("the group reads %v under %s, want the stored name and parent, description resent and variables {\"k\":\"v\"}", got.Attributes, got.parent())
		}
	})

	t.Run("removing a host from a group", func(t *testing.T) {
		if code, body := f.send(t, http.MethodDelete, "/api/v2/ansible/hosts/"+s.ownedHost.ID.String()+"/groups/"+s.ownedGroup.ID.String(), ""); code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204 (%s)", code, body)
		}
		if n := f.links(t, s.ownedHost.ID, s.ownedGroup.ID); n != 0 {
			t.Errorf("%d join rows remain, want none", n)
		}
	})

	t.Run("deleting a host", func(t *testing.T) {
		if code, body := f.send(t, http.MethodDelete, hostPath, ""); code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204 (%s)", code, body)
		}
		if code, _ := f.send(t, http.MethodGet, hostPath, ""); code != http.StatusNotFound {
			t.Errorf("GET the deleted host = %d, want 404", code)
		}
		if n := f.rows(t, "SELECT count(*) FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id = ?", s.host.ID); n != 0 {
			t.Errorf("%d join rows of the deleted host remain, want none", n)
		}
	})

	t.Run("deleting a group", func(t *testing.T) {
		if code, body := f.send(t, http.MethodDelete, groupPath, ""); code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204 (%s)", code, body)
		}
		if code, _ := f.send(t, http.MethodGet, groupPath, ""); code != http.StatusNotFound {
			t.Errorf("GET the deleted group = %d, want 404", code)
		}
		if n := f.rows(t, "SELECT count(*) FROM ansible_inventory_host_groups WHERE ansible_inventory_group_id = ?", s.group.ID); n != 0 {
			t.Errorf("%d join rows of the deleted group remain, want none", n)
		}
	})

	// A client that read a host or group before a sync changed it resends what it read: that is a
	// change of what is stored now, and it is refused with nothing written; the retry without
	// those fields keeps what the sync wrote.
	host, child, pa, pb := "synced-"+f.sfx, "child-"+f.sfx, "pa-"+f.sfx, "pb-"+f.sfx
	file := func(address string, v int, parent string) string {
		other := pa
		if parent == pa {
			other = pb
		}
		return `{"_meta": {"hostvars": {"` + host + `": {"ansible_host": "` + address + `", "v": ` + mustJSON(t, v) + `}, "o-` + f.sfx + `": {}}},
		  "` + parent + `": {"children": ["` + child + `"]},
		  "` + other + `": {"hosts": ["o-` + f.sfx + `"]},
		  "` + child + `": {"hosts": ["` + host + `"]}}`
	}
	f.syncFile(t, file("10.1.0.1", 1, pa))
	syncedPath := "/api/v2/ansible/hosts/" + f.hostByName(t, host).ID.String()
	childPath := "/api/v2/ansible/groups/" + f.groupByName(t, child).ID.String()
	read := f.get(t, syncedPath).Attributes
	readParent := f.get(t, childPath).parent()
	f.syncFile(t, file("10.1.0.2", 2, pb))
	if read["hostname"] != "10.1.0.1" || readParent != f.groupByName(t, pa).ID.String() {
		t.Fatalf("the first sync left hostname %v under %s, want 10.1.0.1 under %s", read["hostname"], readParent, pa)
	}

	for name, c := range map[string]struct {
		path, stale, retry string
		check              func(t *testing.T)
	}{
		"a hostname read before the sync": {
			syncedPath,
			hostDoc(t, map[string]any{"hostname": read["hostname"], "description": "stale"}),
			hostDoc(t, map[string]any{"description": "stale"}),
			func(t *testing.T) {
				got := f.get(t, syncedPath).Attributes
				if got["description"] != "stale" || got["hostname"] != "10.1.0.2" {
					t.Errorf("the host reads %v, want description stale and the sync's hostname 10.1.0.2", got)
				}
			},
		},
		"variables read before the sync": {
			syncedPath,
			hostDoc(t, map[string]any{"variables": read["variables"], "description": "stale vars"}),
			hostDoc(t, map[string]any{"description": "stale vars"}),
			func(t *testing.T) {
				got := f.get(t, syncedPath).Attributes
				if got["description"] != "stale vars" || mustJSON(t, got["variables"]) != `{"ansible_host":"10.1.0.2","v":2}` {
					t.Errorf("the host reads %v, want description stale vars and the sync's variables", got)
				}
			},
		},
		"a parent the sync replaced": {
			childPath,
			groupDoc(t, map[string]any{"description": "stale"}, readParent),
			groupDoc(t, map[string]any{"description": "stale"}, ""),
			func(t *testing.T) {
				got := f.get(t, childPath)
				if got.Attributes["description"] != "stale" || got.parent() != f.groupByName(t, pb).ID.String() {
					t.Errorf("the group reads %v under %s, want description stale under the sync's parent %s", got.Attributes, got.parent(), pb)
				}
			},
		},
	} {
		t.Run("resending "+name, func(t *testing.T) {
			before := f.snapshot(t, s.id)
			code, body := f.send(t, http.MethodPatch, c.path, c.stale)
			assertRefusal(t, code, body, vcsRefusal)
			if now := f.snapshot(t, s.id); now != before {
				t.Errorf("the refused update changed the inventory:\nbefore:\n%s\nafter:\n%s", before, now)
			}
			if code, body := f.send(t, http.MethodPatch, c.path, c.retry); code != http.StatusOK {
				t.Fatalf("the retry answered %d, want 200 (%s)", code, body)
			}
			c.check(t)
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshalling %v: %v", v, err)
	}
	return string(raw)
}

func TestVCSFileWins_OtherTypesUnchanged(t *testing.T) {
	f := setupFileWinsRoutes(t)

	for kind, s := range map[string]fileWinsInventory{"static": f.static, "dynamic": f.dynamic} {
		t.Run(kind, func(t *testing.T) { f.assertOpenInventory(t, s) })
	}

	t.Run("constructed", func(t *testing.T) {
		s := f.constructed
		for table, name := range f.collectionCreates(t, s) {
			path, doc := "/api/v2/ansible/inventories/"+s.id.String()+"/hosts", hostDoc(t, map[string]any{"name": name, "hostname": "10.0.0.9"})
			if table == "ansible_inventory_groups" {
				path, doc = "/api/v2/ansible/inventories/"+s.id.String()+"/groups", groupDoc(t, map[string]any{"name": name}, "")
			}
			code, body := f.send(t, http.MethodPost, path, doc)
			assertRefusal(t, code, body, constructedRefusal)
		}
		groupPath := "/api/v2/ansible/groups/" + s.group.ID.String()
		for name, send := range map[string]func() (int, []byte){
			"attaching a host to a group": func() (int, []byte) {
				return f.send(t, http.MethodPost, "/api/v2/ansible/hosts/"+s.host.ID.String()+"/groups/"+s.loose.ID.String(), "")
			},
			"attaching a host to a group it is already in": func() (int, []byte) {
				return f.send(t, http.MethodPost, "/api/v2/ansible/hosts/"+s.host.ID.String()+"/groups/"+s.group.ID.String(), "")
			},
			"moving a group to another group": func() (int, []byte) {
				return f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{}, s.loose.ID.String()))
			},
			"moving a group under a group of another inventory": func() (int, []byte) {
				return f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{}, f.foreign.ID.String()))
			},
			"moving a group under a group that does not exist": func() (int, []byte) {
				return f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{}, uuid.NewString()))
			},
		} {
			t.Run(name, func(t *testing.T) {
				before := f.snapshot(t, s.id)
				code, body := send()
				assertRefusal(t, code, body, constructedRefusal)
				if after := f.snapshot(t, s.id); after != before {
					t.Errorf("the inventory changed:\nbefore:\n%s\nafter:\n%s", before, after)
				}
			})
		}
		f.assertEditsReadBack(t, s)
		f.assertLegacyRenameIsBadRequest(t, s)
	})

	for kind, s := range map[string]fileWinsInventory{"static": f.static, "dynamic": f.dynamic, "vcs": f.vcs, "constructed": f.constructed} {
		t.Run(kind+": resending a stored parent in another inventory", func(t *testing.T) {
			path := "/api/v2/ansible/groups/" + s.legacy.ID.String()
			before := f.snapshot(t, s.id)
			if code, body := f.send(t, http.MethodPatch, path, groupDoc(t, map[string]any{"description": "noted"}, f.foreign.ID.String())); code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400 (%s)", code, body)
			}
			if after := f.snapshot(t, s.id); after != before {
				t.Errorf("the inventory changed after a 400:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
		t.Run(kind+": attaching what the route does not find", func(t *testing.T) { f.assertAttachNotFound(t, s) })
	}

	source := func(inventory uuid.UUID) (int, []byte) {
		return f.send(t, http.MethodPost, "/api/v2/ansible/inventories/"+inventory.String()+"/sources",
			neighbourDocument(t, "inventory-sources", map[string]any{"name": "src-" + uuid.NewString()[:8], "source-type": "custom"}, nil, nil))
	}
	if code, body := source(f.vcs.id); code != http.StatusCreated {
		t.Errorf("creating a source on the VCS inventory = %d, want 201 (%s)", code, body)
	}
	code, body := source(f.constructed.id)
	assertRefusal(t, code, body, constructedRefusal)
}

// assertOpenInventory holds a static or dynamic inventory to accepting every AC-01 write with
// valid same-inventory targets and every AC-02 request, each reading back field by field, a
// repeated attach to one join row, and a foreign or missing parent to 400.
func (f *fileWinsRoutesFixture) assertOpenInventory(t *testing.T, s fileWinsInventory) {
	t.Helper()
	for table, name := range f.collectionCreates(t, s) {
		path, doc := "/api/v2/ansible/inventories/"+s.id.String()+"/hosts", hostDoc(t, map[string]any{"name": name, "hostname": "10.0.0.9", "port": 2201})
		if table == "ansible_inventory_groups" {
			path, doc = "/api/v2/ansible/inventories/"+s.id.String()+"/groups", groupDoc(t, map[string]any{"name": name, "description": "made"}, s.parent.ID.String())
		}
		if code, body := f.send(t, http.MethodPost, path, doc); code != http.StatusCreated {
			t.Errorf("POST %s = %d, want 201 (%s)", path, code, body)
		}
		if table == "ansible_inventory_hosts" {
			if n := f.rows(t, "SELECT count(*) FROM ansible_inventory_hosts WHERE inventory_id = ? AND name = ? AND hostname = '10.0.0.9' AND port = 2201", s.id, name); n != 1 {
				t.Errorf("%d hosts named %s with the sent fields, want 1", n, name)
			}
		} else if n := f.rows(t, "SELECT count(*) FROM ansible_inventory_groups WHERE inventory_id = ? AND name = ? AND description = 'made' AND parent_id = ?", s.id, name, s.parent.ID); n != 1 {
			t.Errorf("%d groups named %s with the sent fields, want 1", n, name)
		}
	}
	attach := "/api/v2/ansible/hosts/" + s.host.ID.String() + "/groups/" + s.loose.ID.String()
	for range 2 {
		if code, body := f.send(t, http.MethodPost, attach, ""); code != http.StatusNoContent {
			t.Errorf("POST %s = %d, want 204 (%s)", attach, code, body)
		}
	}
	if n := f.links(t, s.host.ID, s.loose.ID); n != 1 {
		t.Errorf("%d join rows after a repeated attach, want 1", n)
	}
	groupPath := "/api/v2/ansible/groups/" + s.group.ID.String()
	for name, parent := range map[string]string{"another inventory": f.foreign.ID.String(), "nowhere": uuid.NewString()} {
		before := f.snapshot(t, s.id)
		if code, body := f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{}, parent)); code != http.StatusBadRequest {
			t.Errorf("moving a group under a group of %s = %d, want 400 (%s)", name, code, body)
		}
		if after := f.snapshot(t, s.id); after != before {
			t.Errorf("the inventory changed after a 400:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	}
	if code, body := f.send(t, http.MethodPatch, groupPath, groupDoc(t, map[string]any{}, s.loose.ID.String())); code != http.StatusOK {
		t.Errorf("moving a group = %d, want 200 (%s)", code, body)
	}
	if got := f.get(t, groupPath).parent(); got != s.loose.ID.String() {
		t.Errorf("the moved group hangs under %s, want %s", got, s.loose.ID)
	}
	f.assertEditsReadBack(t, s)
	f.assertLegacyRenameIsBadRequest(t, s)
}

// assertEditsReadBack sends every AC-02 request and checks each answers 200 and reads back as sent.
func (f *fileWinsRoutesFixture) assertEditsReadBack(t *testing.T, s fileWinsInventory) {
	t.Helper()
	hostPath := "/api/v2/ansible/hosts/" + s.host.ID.String()
	groupPath := "/api/v2/ansible/groups/" + s.parent.ID.String()
	for i, attrs := range []map[string]any{
		{"name": "renamed-" + f.sfx},
		{"hostname": "10.9.9.9"},
		{"variables": map[string]any{"changed": true}},
		{"name": "renamed-again-" + f.sfx, "description": "new", "port": 2222, "enabled": false},
	} {
		if code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, attrs)); code != http.StatusOK {
			t.Errorf("host PATCH %d = %d, want 200 (%s)", i, code, body)
			continue
		}
		got := f.get(t, hostPath).Attributes
		for attr, want := range attrs {
			if mustJSON(t, got[attr]) != mustJSON(t, want) {
				t.Errorf("host PATCH %d: %s reads %s, want %s", i, attr, mustJSON(t, got[attr]), mustJSON(t, want))
			}
		}
	}
	for i, attrs := range []map[string]any{
		{"name": "renamed-" + f.sfx},
		{"name": "renamed-again-" + f.sfx, "description": "new", "variables": map[string]any{"z": 1}},
	} {
		if code, body := f.send(t, http.MethodPatch, groupPath, groupDoc(t, attrs, "")); code != http.StatusOK {
			t.Errorf("group PATCH %d = %d, want 200 (%s)", i, code, body)
			continue
		}
		got := f.get(t, groupPath).Attributes
		for attr, want := range attrs {
			if mustJSON(t, got[attr]) != mustJSON(t, want) {
				t.Errorf("group PATCH %d: %s reads %s, want %s", i, attr, mustJSON(t, got[attr]), mustJSON(t, want))
			}
		}
	}
}

// assertLegacyRenameIsBadRequest holds a rename that resends a stored parent in another inventory
// to 400 on a type that does not refuse renames, with the group unchanged.
func (f *fileWinsRoutesFixture) assertLegacyRenameIsBadRequest(t *testing.T, s fileWinsInventory) {
	t.Helper()
	before := f.snapshot(t, s.id)
	code, body := f.send(t, http.MethodPatch, "/api/v2/ansible/groups/"+s.legacy.ID.String(), groupDoc(t, map[string]any{"name": "renamed-legacy-" + f.sfx}, f.foreign.ID.String()))
	if code != http.StatusBadRequest {
		t.Errorf("renaming a group that resends a parent in another inventory = %d, want 400 (%s)", code, body)
	}
	if after := f.snapshot(t, s.id); after != before {
		t.Errorf("the inventory changed after a 400:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// A file sync stores the engine's numbers exactly, and a host PATCH that resends them compares by
// exact value (#1274, AC-05, D7). The host enters through the file sync's completion, and its
// stored values are read by SQL before any request. Another spelling of the same numbers answers
// 200 and leaves the stored text as it was; a value past float64 precision answers 409; a number
// the database cannot store answers 422. No refused request writes anything.
func TestVCSFileWins_ExactNumbersCompareByValue(t *testing.T) {
	f := setupFileWinsRoutes(t)
	// Registered after the fixture's cleanup, so it runs first: the sync's work item and history.
	t.Cleanup(func() {
		f.db.Where("inventory_id = ?", f.vcs.id).Delete(&models.WorkItem{})
		f.db.Where("inventory_id = ?", f.vcs.id).Delete(&models.AnsibleInventorySync{})
	})
	name := "exact-" + f.sfx
	output := `{"_meta": {"hostvars": {"` + name + `": {"n": 1000, "small": 0.00001230, "big": 9007199254740993, "huge": 1e400}}},
	  "all": {"children": ["ungrouped"]}, "ungrouped": {"hosts": ["` + name + `"]}}`

	now := time.Now()
	item := &models.WorkItem{
		OrganizationID: f.orgID, Kind: models.WorkItemInventoryFileSync, InventoryID: &f.vcs.id,
		Status: models.WorkItemStatusRunning, TriggeredBy: "manual", QueuedAt: &now, StartedAt: &now, Attempt: 1,
	}
	if err := f.db.Create(item).Error; err != nil {
		t.Fatalf("seeding the file sync: %v", err)
	}
	runtime := ansiblesvc.NewWorkItemRuntime(f.db, nil, nil)
	if err := runtime.Started(item); err != nil {
		t.Fatalf("starting the file sync: %v", err)
	}
	finished, err := runtime.FinishedContext(t.Context(), item, models.WorkItemStatusCompleted, "", &runnercontract.WorkResult{Inventory: json.RawMessage(output)})
	if err != nil || !finished {
		t.Fatalf("finishing the file sync: finished %v, %v", finished, err)
	}
	var status string
	if err := f.db.Raw("SELECT status FROM work_items WHERE id = ?", item.ID).Scan(&status).Error; err != nil || status != models.WorkItemStatusCompleted {
		t.Fatalf("the file sync reads %q (%v), want completed", status, err)
	}

	host := f.hostByName(t, name)
	hostPath := "/api/v2/ansible/hosts/" + host.ID.String()
	variablesText := func(t *testing.T) string {
		t.Helper()
		var text string
		if err := f.db.Raw("SELECT variables::text FROM ansible_inventory_hosts WHERE id = ?", host.ID).Scan(&text).Error; err != nil {
			t.Fatalf("reading the host's variables: %v", err)
		}
		return text
	}
	// The sync's values, read by SQL before any request.
	for path, want := range map[string]string{"n": "1000", "small": "0.00001230", "big": "9007199254740993", "huge": "1" + strings.Repeat("0", 400)} {
		var row struct{ Text, Typ string }
		if err := f.db.Raw("SELECT variables ->> ? AS text, jsonb_typeof(variables -> ?) AS typ FROM ansible_inventory_hosts WHERE id = ?", path, path, host.ID).Scan(&row).Error; err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		if row.Text != want || row.Typ != "number" {
			t.Fatalf("%s = %q (%s) after the sync, want the number %s", path, row.Text, row.Typ, want)
		}
	}

	t.Run("another spelling of the same numbers answers 200 and keeps the stored text", func(t *testing.T) {
		before := variablesText(t)
		code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, map[string]any{"description": "resent", "variables": map[string]any{
			"n": json.Number("1e3"), "small": json.Number("1.230e-5"), "big": json.Number("9007199254740993"), "huge": json.Number("1e400"),
		}}))
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", code, body)
		}
		if after := variablesText(t); after != before {
			t.Errorf("the stored variables went from %s to %s", before, after)
		}
	})

	t.Run("a value past float64 precision answers 409", func(t *testing.T) {
		before := f.snapshot(t, f.vcs.id)
		code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, map[string]any{"variables": map[string]any{
			"n": json.Number("1000"), "small": json.Number("0.00001230"), "big": json.Number("9007199254740992"), "huge": json.Number("1e400"),
		}}))
		assertRefusal(t, code, body, vcsRefusal)
		if after := f.snapshot(t, f.vcs.id); after != before {
			t.Errorf("the refused update changed the inventory:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("a number the database cannot store answers 422", func(t *testing.T) {
		before := f.snapshot(t, f.vcs.id)
		code, body := f.send(t, http.MethodPatch, hostPath, hostDoc(t, map[string]any{"variables": map[string]any{"x": json.Number("0e1073741824")}}))
		if code != http.StatusUnprocessableEntity {
			t.Errorf("status = %d, want 422 (%s)", code, body)
		} else if !strings.Contains(string(body), "data.attributes.variables holds a number outside the range the database can store") {
			t.Errorf("the 422 does not name the field and the limit: %s", body)
		}
		if after := f.snapshot(t, f.vcs.id); after != before {
			t.Errorf("the refused update changed the inventory:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
}
