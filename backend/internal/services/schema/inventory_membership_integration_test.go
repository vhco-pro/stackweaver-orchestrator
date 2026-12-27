// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
)

func TestSchemaStep_ClassifiesLegacyInventoryMemberships(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	fileInventory := uuid.New()
	mustExec(t, db, `UPDATE ansible_inventories SET type = 'dynamic' WHERE id = ?`, w.inventory)
	mustExec(t, db, `INSERT INTO ansible_inventories (id, name, organization_id, type) VALUES (?, 'file', ?, 'vcs')`, fileInventory, w.org)
	source := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_inventory_sources (id, inventory_id, name, type, enabled, update_on_launch, group_by_region)
		VALUES (?, ?, 'cloud', 'custom', true, false, false)`, source, w.inventory)
	type membership struct {
		name        string
		inventory   uuid.UUID
		hostSource  *uuid.UUID
		groupSource *uuid.UUID
		want        string
		host, group uuid.UUID
	}
	links := []membership{
		{name: "source-owned", inventory: w.inventory, hostSource: &source, groupSource: &source, want: "{}"},
		{name: "hand group", inventory: w.inventory, hostSource: &source, want: "hand"},
		{name: "hand host", inventory: w.inventory, groupSource: &source, want: "hand"},
		{name: "file-owned", inventory: fileInventory, want: "{}"},
	}
	for i := range links {
		link := &links[i]
		link.host, link.group = uuid.New(), uuid.New()
		mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, source_id, enabled)
			VALUES (?, ?, ?, ?, true)`, link.host, link.inventory, link.name, link.hostSource)
		mustExec(t, db, `INSERT INTO ansible_inventory_groups (id, inventory_id, name, source_id)
			VALUES (?, ?, ?, ?)`, link.group, link.inventory, link.name, link.groupSource)
		mustExec(t, db, `INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id)
			VALUES (?, ?)`, link.host, link.group)
	}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		got := scalar[string](t, db, `SELECT COALESCE(reported_by::text, 'hand') FROM ansible_inventory_host_groups
			WHERE ansible_inventory_host_id = ? AND ansible_inventory_group_id = ?`, link.host, link.group)
		if got != link.want {
			t.Errorf("%s membership provenance = %q, want %q", link.name, got, link.want)
		}
	}
}
