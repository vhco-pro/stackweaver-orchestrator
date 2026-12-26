// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// connectionSettings are the become user and port a credential's row holds; NULL reads as neither.
type connectionSettings struct {
	User string
	Port int
}

func connectionSettingsOf(t *testing.T, db *gorm.DB, id uuid.UUID) connectionSettings {
	t.Helper()
	return scalar[connectionSettings](t, db, `SELECT coalesce(ssh_become_user, '') AS user, coalesce(ssh_port, 0) AS port
		FROM ansible_credentials WHERE id = ?`, id)
}

// The become user root and port 22 that the previous release stored on every credential become none at
// the upgrade (#1626, D1), and a value somebody typed stays. It happens once: root and 22 stored after
// the upgrade are somebody's choice.
func TestSchemaStep_StoredDefaultsBecomeNone(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)

	add := func(credentialType, user string, port int) uuid.UUID {
		t.Helper()
		id := w.credential(t, db, credentialType)
		mustExec(t, db, `UPDATE ansible_credentials SET ssh_become_user = ?, ssh_port = ? WHERE id = ?`, user, port, id)
		return id
	}
	unset := w.credential(t, db, "ssh")
	if got := connectionSettingsOf(t, db, unset); got != (connectionSettings{"root", 22}) {
		t.Fatalf("the previous release's row holds %+v, want root and 22: this test proves nothing without it", got)
	}
	want := map[uuid.UUID]connectionSettings{
		unset:                              {},
		add("ssh", "root", 22):             {},
		add("ssh", "oracle", 22):           {User: "oracle"},
		add("machine-ssh", "root", 2222):   {Port: 2222},
		add("machine-ssh", "oracle", 2222): {User: "oracle", Port: 2222},
		add("vault", "root", 22):           {},
	}
	check := func(when string) {
		t.Helper()
		for id, settings := range want {
			if got := connectionSettingsOf(t, db, id); got != settings {
				t.Errorf("%s a row holds %+v, want %+v", when, got, settings)
			}
		}
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	check("after the upgrade")
	if added := w.credential(t, db, "ssh"); connectionSettingsOf(t, db, added) != (connectionSettings{}) {
		t.Errorf("a new row without either holds %+v, want none", connectionSettingsOf(t, db, added))
	}
	if n := scalar[int](t, db, `SELECT count(*) FROM ansible_credentials WHERE become_method <> ''`); n != 0 {
		t.Errorf("%d rows hold a become method after the upgrade, want none", n)
	}

	want[add("ssh", "root", 22)] = connectionSettings{User: "root", Port: 22}
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	check("after a second start")
}
