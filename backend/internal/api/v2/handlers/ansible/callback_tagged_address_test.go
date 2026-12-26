// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A provisioning callback finds the calling machine among the inventory's hosts by its address,
// and one place it looks is the host's stored ansible_host variable (#910). For a host a dynamic
// source discovered, that variable is stored as the engine printed it:
// {"__ansible_unsafe": "10.0.0.5"}. The handler read it with a plain string assertion, so a
// machine that a cloud source had discovered could not call back: its name is a DNS name, its
// Hostname was that same name, and the one field holding its address was not seen.
//
// The row below is one written before the parser read the address through the tag, so its
// Hostname is still its name; the callback must find it without waiting for the next sync.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestProvisioningCallback_

//go:build integration

package ansible_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestProvisioningCallback_FindsAHostByItsTaggedAddress(t *testing.T) {
	f := newCallbackFixture(t)
	inventory := f.inventory(t)
	seed := func(name string, variables models.InventoryVariables) string {
		t.Helper()
		f.create(t, &models.AnsibleInventoryHost{InventoryID: inventory.ID, Name: name, Hostname: name, Enabled: true, Variables: variables})
		return name
	}
	tagged := seed("ip-10-87-2-5.compute.internal", models.InventoryVariables{"ansible_host": map[string]any{"__ansible_unsafe": "10.87.2.5"}})
	bare := seed("ip-10-87-2-6.compute.internal", models.InventoryVariables{"ansible_host": "10.87.2.6"})
	seed("ip-10-87-2-7.compute.internal", models.InventoryVariables{"ansible_host": map[string]any{"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256\n30393936\n"}})
	template := f.template(t, inventory, nil)

	for _, tt := range []struct{ name, address, want string }{
		{"an address the engine tagged as untrusted", "10.87.2.5", tagged},
		{"an address stored bare", "10.87.2.6", bare},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if job := f.wantJob(t, f.call(t, template.ID, tt.address, jsonBody, callbackKey), http.StatusCreated); job.Limit != tt.want {
				t.Errorf("a callback from %s is for %q, want %q", tt.address, job.Limit, tt.want)
			}
		})
	}
	t.Run("the address of a vault-encrypted host", func(t *testing.T) {
		if rec := f.call(t, template.ID, "10.87.2.7", jsonBody, callbackKey); rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
		}
	})
}

// The caller's host is found wherever it is in a large inventory, also when hosts are in more groups than
// one statement takes parameters.
func TestProvisioningCallback_FindsHostPastTenThousand(t *testing.T) {
	f := newCallbackFixture(t)
	inventory := f.inventory(t)
	t.Cleanup(func() {
		groups := f.db.Model(&models.AnsibleInventoryGroup{}).Select("id").Where("inventory_id = ?", inventory.ID)
		f.db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_group_id IN (?)", groups)
		// Else the deletion of each host reads past every link just deleted, which takes half a minute.
		f.db.Exec("VACUUM ansible_inventory_host_groups")
		f.db.Where("inventory_id = ?", inventory.ID).Delete(&models.AnsibleInventoryGroup{})
	})
	if err := f.db.Exec(`INSERT INTO ansible_inventory_hosts (id, inventory_id, name, hostname, enabled)
		SELECT uuid_generate_v4(), ?, 'h' || lpad(g::text, 6, '0'), '10.' || ((g / 65536) % 256) || '.' || ((g / 256) % 256) || '.' || (g % 256), true
		FROM generate_series(1, 10001) g`, inventory.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Exec(`WITH g AS (
			INSERT INTO ansible_inventory_groups (id, inventory_id, name)
			SELECT uuid_generate_v4(), ?, 'g' || n FROM generate_series(1, 66000) n RETURNING id)
		INSERT INTO ansible_inventory_host_groups (ansible_inventory_group_id, ansible_inventory_host_id)
		SELECT g.id, h.id FROM g, ansible_inventory_hosts h WHERE h.inventory_id = ? AND h.name = 'h000001'`, inventory.ID, inventory.ID).Error; err != nil {
		t.Fatal(err)
	}
	template := f.template(t, inventory, nil)
	// Host 10,001 has name h010001 and hostname 10.0.39.17 (10001 = 39*256 + 17).
	if job := f.wantJob(t, f.call(t, template.ID, "10.0.39.17", jsonBody, callbackKey), http.StatusCreated); job.Limit != "h010001" {
		t.Errorf("a callback from 10.0.39.17 is for %q, want h010001", job.Limit)
	}
}
