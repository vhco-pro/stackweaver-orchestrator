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
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. The fixture's cleanup
// deletes every host of its inventory. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestProvisioningCallback_

//go:build integration

package ansible

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestProvisioningCallback_FindsAHostByItsTaggedAddress(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	inventoryID := uuid.MustParse(f.inventoryID)
	sfx := uuid.NewString()[:8]
	seed := func(name string, variables models.InventoryVariables) {
		t.Helper()
		host := &models.AnsibleInventoryHost{InventoryID: inventoryID, Name: name, Hostname: name, Enabled: true, Variables: variables}
		if err := f.inventoryRepo.CreateHost(host); err != nil {
			t.Fatalf("seeding host %s: %v", name, err)
		}
	}
	tagged := "ip-10-87-2-5-" + sfx + ".compute.internal"
	bare := "ip-10-87-2-6-" + sfx + ".compute.internal"
	vaulted := "ip-10-87-2-7-" + sfx + ".compute.internal"
	seed(tagged, models.InventoryVariables{"ansible_host": map[string]any{"__ansible_unsafe": "10.87.2.5"}})
	seed(bare, models.InventoryVariables{"ansible_host": "10.87.2.6"})
	// Ciphertext is not an address: a caller cannot match a host by sending it.
	const ciphertext = "$ANSIBLE_VAULT;1.1;AES256\n30393936\n"
	seed(vaulted, models.InventoryVariables{"ansible_host": map[string]any{"__ansible_vault": ciphertext}})
	h := &ProvisioningCallbackHandler{inventoryRepo: f.inventoryRepo}

	tests := []struct {
		name     string
		clientIP string
		want     string
	}{
		{"an address the engine tagged as untrusted", "10.87.2.5", tagged},
		{"an address stored bare", "10.87.2.6", bare},
		{"an address nobody has", "10.87.2.99", ""},
		{"the ciphertext of a vault-encrypted address", ciphertext, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := h.findRequestingHost(inventoryID, tt.clientIP); got != tt.want {
				t.Errorf("findRequestingHost(%q) = %q, want %q", tt.clientIP, got, tt.want)
			}
		})
	}
}

func TestProvisioningCallback_FindsHostPastTenThousand(t *testing.T) {
	db := dbtest.Throwaway(t, "cbhost_", &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org, inventory := uuid.New(), uuid.New()
	if err := db.Exec(`INSERT INTO organizations (id, name, ansible_job_retention_days, cost_estimation_enabled) VALUES (?, 'cbhost', 30, false)`, org).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO ansible_inventories (id, name, organization_id) VALUES (?, 'large', ?)`, inventory, org).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO ansible_inventory_hosts (id, inventory_id, name, hostname, enabled)
		SELECT uuid_generate_v4(), ?, 'h' || lpad(g::text, 6, '0'), '10.' || ((g / 65536) % 256) || '.' || ((g / 256) % 256) || '.' || (g % 256), true
		FROM generate_series(1, 10001) g`, inventory).Error; err != nil {
		t.Fatal(err)
	}
	// The first page of hosts is in more groups than one statement takes parameters.
	if err := db.Exec(`WITH g AS (
			INSERT INTO ansible_inventory_groups (id, inventory_id, name)
			SELECT uuid_generate_v4(), ?, 'g' || n FROM generate_series(1, 66000) n RETURNING id)
		INSERT INTO ansible_inventory_host_groups (ansible_inventory_group_id, ansible_inventory_host_id)
		SELECT g.id, h.id FROM g, ansible_inventory_hosts h WHERE h.inventory_id = ? AND h.name = 'h000001'`, inventory, inventory).Error; err != nil {
		t.Fatal(err)
	}
	h := &ProvisioningCallbackHandler{inventoryRepo: repository.NewAnsibleInventoryRepository(db)}
	// Host 10,001 has name h010001 and hostname 10.0.39.17 (10001 = 39*256 + 17).
	if got := h.findRequestingHost(inventory, "10.0.39.17"); got != "h010001" {
		t.Errorf("findRequestingHost(10.0.39.17) = %q, want h010001", got)
	}
}
