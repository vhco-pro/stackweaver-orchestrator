// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func hostPortOf(t *testing.T, db *gorm.DB, id uuid.UUID) *int {
	t.Helper()
	var port *int
	if err := db.Raw(`SELECT port FROM ansible_inventory_hosts WHERE id = ?`, id).Scan(&port).Error; err != nil {
		t.Fatalf("reading host %s port: %v", id, err)
	}
	return port
}

// The port 22 that earlier releases stored by default on every inventory host becomes NULL once at
// the upgrade (#1661), the column loses its default while staying nullable, another port stays, and
// a 22 saved after the upgrade survives the next API start.
func TestSchemaStep_HostDefaultPortBecomesNone(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)

	insertHost := func(name string, port any) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if port == "default" {
			mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, enabled) VALUES (?, ?, ?, true)`, id, w.inventory, name)
		} else {
			mustExec(t, db, `INSERT INTO ansible_inventory_hosts (id, inventory_id, name, port, enabled) VALUES (?, ?, ?, ?, true)`, id, w.inventory, name, port)
		}
		return id
	}

	defaulted := insertHost("defaulted", "default")
	stored22 := insertHost("stored-22", 22)
	stored2222 := insertHost("stored-2222", 2222)
	storedNil := insertHost("stored-nil", nil)

	if got := hostPortOf(t, db, defaulted); got == nil || *got != 22 {
		t.Fatalf("previous release's row without port holds %v, want 22: this test proves nothing without it", got)
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	var col struct {
		IsNullable    string
		ColumnDefault *string
	}
	if err := db.Raw(`SELECT is_nullable, column_default FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'ansible_inventory_hosts' AND column_name = 'port'`).Scan(&col).Error; err != nil {
		t.Fatalf("inspecting ansible_inventory_hosts.port: %v", err)
	}
	if col.IsNullable != "YES" || col.ColumnDefault != nil {
		t.Errorf("ansible_inventory_hosts.port nullable=%s default=%v, want YES and nil", col.IsNullable, col.ColumnDefault)
	}

	assertPort := func(when string, id uuid.UUID, want *int) {
		t.Helper()
		got := hostPortOf(t, db, id)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("%s: host %s port = %v, want %v", when, id, got, want)
		}
	}
	p2222 := 2222
	assertPort("after upgrade (defaulted)", defaulted, nil)
	assertPort("after upgrade (stored 22)", stored22, nil)
	assertPort("after upgrade (stored 2222)", stored2222, &p2222)
	assertPort("after upgrade (stored nil)", storedNil, nil)

	// A row inserted after the upgrade without a port gets NULL, not 22.
	freshDefault := insertHost("fresh-default", "default")
	assertPort("new row without port", freshDefault, nil)

	// A 22 saved after the upgrade survives the next API start.
	chosen22 := insertHost("chosen-22", 22)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	p22 := 22
	assertPort("after second start (chosen 22)", chosen22, &p22)
	assertPort("after second start (stored 2222)", stored2222, &p2222)
	assertPort("after second start (defaulted)", defaulted, nil)
}
