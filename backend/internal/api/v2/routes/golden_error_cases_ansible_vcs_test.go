// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// The VCS-inventory 409 (#1148): a VCS inventory takes its hosts and groups from its repository
// file, so a hand write its next file sync would undo is refused: adding a host or group,
// attaching a host to a group, moving a group, renaming a host or group, or changing a host's
// hostname or variables (checkHandMadeWrite and UpdateHost in core/services/ansible/inventory.go).

const vcsInventorySummary = "The inventory is a VCS inventory: its hosts and groups come from its repository file."

// vcsInventory is a VCS inventory in the case's copy, shaped as a file sync leaves one: host is
// a member of group, group hangs under parent, and loose has no parent and no members.
type vcsInventory struct {
	id, host, group, parent, loose string
}

func newVCSInventory(t *testing.T, w *writeRun) vcsInventory {
	t.Helper()
	var seeded models.AnsibleInventory
	if err := w.db.First(&seeded, "id = ?", w.id("inventories")).Error; err != nil {
		t.Fatalf("read the seeded inventory: %v", err)
	}
	inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: seeded.OrganizationID, Name: "golden-vcs", Type: models.InventoryTypeVCS}
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: inv.ID, Name: "web1", Hostname: "10.0.1.11", Port: 22, Enabled: true}
	parent := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "all_web"}
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "web", ParentID: &parent.ID}
	loose := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inv.ID, Name: "loose"}
	for _, row := range []any{inv, host, parent, group, loose} {
		if err := w.db.Create(row).Error; err != nil {
			t.Fatalf("create %T in the case's copy: %v", row, err)
		}
	}
	if err := w.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", host.ID, group.ID).Error; err != nil {
		t.Fatalf("create the membership: %v", err)
	}
	return vcsInventory{id: inv.ID.String(), host: host.ID.String(), group: group.ID.String(), parent: parent.ID.String(), loose: loose.ID.String()}
}

func vcsCase(route string, request func(t *testing.T, w *writeRun, c vcsInventory) *http.Request) errorCase {
	return errorCase{
		route: route, name: "vcs-inventory", summary: vcsInventorySummary, status: http.StatusConflict,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return request(t, w, newVCSInventory(t, w))
		},
	}
}

func init() {
	registerErrorCases(
		vcsCase("POST /api/v2/ansible/inventories/:id/hosts", func(t *testing.T, w *writeRun, c vcsInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+c.id+"/hosts",
				document("ansible-hosts", map[string]any{"name": "web2", "hostname": "10.0.1.13", "port": 22, "enabled": true}))
		}),
		vcsCase("POST /api/v2/ansible/inventories/:id/groups", func(t *testing.T, w *writeRun, c vcsInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+c.id+"/groups",
				document("ansible-groups", map[string]any{"name": "webservers-eu"}))
		}),
		vcsCase("PATCH /api/v2/ansible/groups/:id", func(t *testing.T, w *writeRun, c vcsInventory) *http.Request {
			// Moving the loose group under another group.
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/groups/"+c.loose,
				related(document("ansible-groups", map[string]any{}), "parent", "ansible-groups", c.parent))
		}),
		vcsCase("POST /api/v2/ansible/hosts/:id/groups/:group_id", func(t *testing.T, w *writeRun, c vcsInventory) *http.Request {
			return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/hosts/"+c.host+"/groups/"+c.loose, nil)
		}),
		vcsCase("PATCH /api/v2/ansible/hosts/:id", func(t *testing.T, w *writeRun, c vcsInventory) *http.Request {
			// Renaming the host.
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/hosts/"+c.host,
				document("ansible-hosts", map[string]any{"name": "web1-renamed"}))
		}),
	)
}
