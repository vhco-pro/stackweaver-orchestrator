// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/michielvha/stackweaver/core/repository"
)

func TestWorkspaceDefaultBranchUpgrade(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	seedWorkspace(t, db, "ws-release", w.project, "release", "2026-01-01")
	seedWorkspace(t, db, "ws-null", w.project, "null", "2026-01-01")
	mustExec(t, db, "UPDATE workspaces SET vcs_branch = 'release' WHERE id = 'ws-release'")
	mustExec(t, db, "UPDATE workspaces SET vcs_branch = NULL WHERE id = 'ws-null'")

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	seedWorkspace(t, db, "ws-default", w.project, "default", "2026-01-01")
	for id, want := range map[string]string{w.workspace: "main", "ws-release": "release", "ws-null": "", "ws-default": ""} {
		got := scalar[string](t, db, "SELECT COALESCE(vcs_branch, '<null>') FROM workspaces WHERE id = ?", id)
		if got != want {
			t.Errorf("%s stores branch %q, want %q", id, got, want)
		}
	}
	mustExec(t, db, "UPDATE workspaces SET vcs_repository = 'acme/infra', auto_queue_runs = true WHERE id IN (?, ?, ?, ?)",
		w.workspace, "ws-release", "ws-null", "ws-default")
	matches, err := repository.NewWorkspaceRepository(db).FindByVCSRepositoryAndBranch("acme/infra", "trunk", true)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool)
	for _, match := range matches {
		got[match.ID] = true
	}
	if len(got) != 2 || !got["ws-null"] || !got["ws-default"] {
		t.Errorf("default branch matches = %v, want the migrated null and the new empty branch", got)
	}
}
