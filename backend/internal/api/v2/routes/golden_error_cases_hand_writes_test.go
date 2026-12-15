// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// The hand write 409s (#1165, D2): an inventory whose locks are not free within the bound, and a
// host or group name the inventory already has.

const (
	inventoryBusySummary = "A sync of the inventory, or another change, held its locks past the wait bound; nothing was saved."
	duplicateNameSummary = "The inventory already has a host or group with that name."
	groupCycleSummary    = "The parent named is the group itself or one of its descendants, which would make the group its own ancestor."
)

// handWriteInventory is a static inventory in the case's copy with a host that is a member of a
// group, beside a second host and group whose names a rename can collide with.
type handWriteInventory struct {
	id, host, group, otherHost, otherGroup string
	hostName, groupName                    string
}

func newHandWriteInventory(t *testing.T, w *writeRun) handWriteInventory {
	t.Helper()
	var seeded models.AnsibleInventory
	if err := w.db.First(&seeded, "id = ?", w.id("inventories")).Error; err != nil {
		t.Fatalf("read the seeded inventory: %v", err)
	}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: seeded.OrganizationID, ProjectID: seeded.ProjectID, Name: "golden-hand-writes", Type: models.InventoryTypeStatic}
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: inv.ID, Name: "web1", Hostname: "10.0.1.11", Port: 22, Enabled: true}
	otherHost := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: inv.ID, Name: "web2", Hostname: "10.0.1.12", Port: 22, Enabled: true}
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "web"}
	otherGroup := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "db"}
	for _, row := range []any{inv, host, otherHost, group, otherGroup} {
		if err := w.db.Create(row).Error; err != nil {
			t.Fatalf("create %T in the case's copy: %v", row, err)
		}
	}
	if err := w.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", host.ID, group.ID).Error; err != nil {
		t.Fatalf("create the membership: %v", err)
	}
	return handWriteInventory{
		id: inv.ID.String(), host: host.ID.String(), group: group.ID.String(),
		otherHost: otherHost.ID.String(), otherGroup: otherGroup.ID.String(), hostName: host.Name, groupName: group.Name,
	}
}

// busyCase holds the inventory's sync lock, as an applying sync does, for the whole request, with
// a short wait bound so the case answers in a second.
func busyCase(route string, request func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request) errorCase {
	return errorCase{
		route: route, name: "inventory-busy", summary: inventoryBusySummary, status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			inv := newHandWriteInventory(t, w)
			settings.SetServerWriteTimeout(3 * time.Second)
			t.Cleanup(func() { settings.SetServerWriteTimeout(30 * time.Second) })
			holder := w.db.Begin()
			t.Cleanup(func() { holder.Rollback() })
			if err := repository.LockInventorySync(holder, uuid.MustParse(inv.id)); err != nil {
				t.Fatalf("hold the sync lock: %v", err)
			}
			return request(t, w, inv)
		},
	}
}

func duplicateCase(route string, request func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request) errorCase {
	return errorCase{
		route: route, name: "duplicate-name", summary: duplicateNameSummary, status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return request(t, w, newHandWriteInventory(t, w))
		},
	}
}

func init() {
	createHost := func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
		return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+inv.id+"/hosts",
			document("ansible-hosts", map[string]any{"name": inv.hostName, "hostname": "10.0.1.13", "port": 22, "enabled": true}))
	}
	createGroup := func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
		return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+inv.id+"/groups",
			document("ansible-groups", map[string]any{"name": inv.groupName}))
	}
	renameHost := func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
		return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/hosts/"+inv.otherHost,
			document("ansible-hosts", map[string]any{"name": inv.hostName}))
	}
	renameGroup := func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
		return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+inv.otherGroup,
			document("ansible-groups", map[string]any{"name": inv.groupName}))
	}
	registerErrorCases(
		// A group update refuses a parent that would close a loop (#1332): the other group hangs
		// under the group, then the group is moved under it.
		errorCase{
			route: "PATCH /api/v2/ansible/groups/:id", name: "group-own-ancestor", summary: groupCycleSummary, status: http.StatusBadRequest,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				inv := newHandWriteInventory(t, w)
				if err := w.db.Exec("UPDATE ansible_inventory_groups SET parent_id = ? WHERE id = ?", inv.group, inv.otherGroup).Error; err != nil {
					t.Fatalf("hang the other group under the group: %v", err)
				}
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+inv.group,
					related(document("ansible-groups", map[string]any{}), "parent", "ansible-groups", inv.otherGroup))
			},
		},
		duplicateCase("POST /api/v2/ansible/inventories/:id/hosts", createHost),
		duplicateCase("POST /api/v2/ansible/inventories/:id/groups", createGroup),
		duplicateCase("PATCH /api/v2/ansible/hosts/:id", renameHost),
		duplicateCase("PATCH /api/v2/ansible/groups/:id", renameGroup),
		busyCase("POST /api/v2/ansible/inventories/:id/hosts", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+inv.id+"/hosts",
				document("ansible-hosts", map[string]any{"name": "web3", "hostname": "10.0.1.14", "port": 22, "enabled": true}))
		}),
		busyCase("POST /api/v2/ansible/inventories/:id/groups", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+inv.id+"/groups",
				document("ansible-groups", map[string]any{"name": "app"}))
		}),
		busyCase("PATCH /api/v2/ansible/hosts/:id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/hosts/"+inv.host,
				document("ansible-hosts", map[string]any{"description": "edited by hand"}))
		}),
		busyCase("PATCH /api/v2/ansible/groups/:id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+inv.group,
				document("ansible-groups", map[string]any{"description": "edited by hand"}))
		}),
		busyCase("DELETE /api/v2/ansible/hosts/:id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/hosts/"+inv.host, nil)
		}),
		busyCase("DELETE /api/v2/ansible/groups/:id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/groups/"+inv.group, nil)
		}),
		busyCase("POST /api/v2/ansible/hosts/:id/groups/:group_id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/hosts/"+inv.host+"/groups/"+inv.otherGroup, nil)
		}),
		busyCase("DELETE /api/v2/ansible/hosts/:id/groups/:group_id", func(t *testing.T, w *writeRun, inv handWriteInventory) *http.Request {
			return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/hosts/"+inv.host+"/groups/"+inv.group, nil)
		}),
	)
}
