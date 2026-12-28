// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMigrationPreservesVCSConnectionScope(t *testing.T) {
	db := throwaway(t)
	migrateRelease(t, db, "core/v0.691.0")
	w := seedWorld(t, db)
	connection, module := uuid.New(), uuid.New()
	credential := "gitcred-" + uuid.NewString()[:16]
	mustExec(t, db, "INSERT INTO vcs_connections (id, organization_id, provider, installation_id) VALUES (?, ?, 'github', '123')", connection, w.org)
	for _, table := range []struct {
		name string
		id   any
	}{{"workspaces", w.workspace}, {"ansible_playbooks", w.playbook}, {"ansible_inventories", w.inventory}} {
		mustExec(t, db, "UPDATE "+table.name+" SET vcs_connection_id = ? WHERE id = ?", connection, table.id)
	}
	mustExec(t, db, "INSERT INTO modules (id, organization_id, name, provider, auto_publish_tags, vcs_connection_id) VALUES (?, ?, 'm', 'aws', true, ?)", module, w.org, connection)
	mustExec(t, db, "INSERT INTO git_credentials (id, organization_id, name, kind, vcs_connection_id) VALUES (?, ?, 'g', 'github-app', ?)", credential, w.org, connection)

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if !scalar[bool](t, db, "SELECT organization_scoped FROM vcs_connections WHERE id = ?", connection) {
		t.Fatal("the legacy connection is unavailable to organization-wide consumers")
	}
	if got := scalar[int](t, db, "SELECT version FROM schema_version"); got != baseVersion {
		t.Fatalf("published schema = %d, want %d", got, baseVersion)
	}
	for _, table := range []struct {
		name string
		id   any
	}{
		{"workspaces", w.workspace},
		{"ansible_playbooks", w.playbook},
		{"ansible_inventories", w.inventory},
		{"modules", module},
		{"git_credentials", credential},
	} {
		if got := scalar[string](t, db, "SELECT vcs_connection_id::text FROM "+table.name+" WHERE id = ?", table.id); got != connection.String() {
			t.Errorf("%s connection = %s, want %s", table.name, got, connection)
		}
		mustExec(t, db, "UPDATE "+table.name+" SET name = 'renamed' WHERE id = ?", table.id)
	}
	w.run(t, db, "pending", "plan_only", time.Now())

	otherConnection, project := uuid.New(), uuid.New()
	mustExec(t, db, "INSERT INTO vcs_connections (id, organization_id, provider, installation_id) VALUES (?, ?, 'github', '456')", otherConnection, w.org)
	mustExec(t, db, "INSERT INTO projects (id, name, organization_id) VALUES (?, 'extra', ?)", project, w.org)
	mustExec(t, db, "INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id) VALUES (?, ?), (?, ?)", connection, project, otherConnection, w.project)
	mustExec(t, db, "UPDATE vcs_connections SET organization_scoped = false WHERE id = ?", connection)
	mustExec(t, db, "DELETE FROM projects WHERE id = ?", project)
	mustExec(t, db, "DELETE FROM vcs_connections WHERE id = ?", otherConnection)
	if got := scalar[int](t, db, "SELECT count(*) FROM vcs_connection_allowed_projects"); got != 0 {
		t.Errorf("allowed projects remaining after deleting either parent = %d, want 0", got)
	}
	if scalar[bool](t, db, "SELECT organization_scoped FROM vcs_connections WHERE id = ?", connection) {
		t.Error("deleting the last allowed project widened the connection")
	}
}
