// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTeamSSOMappingUpgradePreservesTeams(t *testing.T) {
	db := throwaway(t)
	const precedingRevision = "d1dffd61c59541d5fd2faa720c5de090c6b98e23"
	migrateRelease(t, db, precedingRevision)
	if got := scalar[int](t, db, "SELECT version FROM schema_version"); got != 75 {
		t.Fatalf("source schema version = %d, want 75", got)
	}
	for _, table := range []string{"team_sso_providers", "organization_member_sources", "sso_group_fences"} {
		if !db.Migrator().HasTable(table) {
			t.Fatalf("source schema has no %s table", table)
		}
	}
	const constraint = "uni_teams_sso_team_id"
	const index = "idx_teams_sso_team_id"
	source := dumpCatalogue(t, db)
	if !strings.Contains(source, "constraint teams "+constraint+" ") || !strings.Contains(source, "index CREATE INDEX "+index+" ") {
		t.Fatal("source schema must have the group constraint and lookup index")
	}

	org := seedWorld(t, db).org
	for _, group := range []string{"engineering", "operations"} {
		mustExec(t, db, `INSERT INTO teams (id, organization_id, name, sso_team_id, allow_member_token_management)
			VALUES (?, ?, ?, ?, true)`, uuid.New(), org, group, group)
	}
	const teamRows = "SELECT to_jsonb(teams)::text FROM teams ORDER BY id"
	wantRows := scalarSlice(t, db, teamRows)

	var upgraded string
	for run := 1; run <= 2; run++ {
		if err := Migrate(t.Context(), db, Options{}); err != nil {
			t.Fatalf("migrating on run %d: %v", run, err)
		}
		if got := scalarSlice(t, db, teamRows); !slices.Equal(got, wantRows) {
			t.Errorf("run %d changed teams: got %v, want %v", run, got, wantRows)
		}
		catalogue := dumpCatalogue(t, db)
		if strings.Contains(catalogue, constraint) {
			t.Errorf("run %d still has %s", run, constraint)
		}
		if !strings.Contains(catalogue, "index CREATE INDEX "+index+" ") {
			t.Errorf("run %d lost %s", run, index)
		}
		if run == 2 && catalogue != upgraded {
			t.Error("second migration changed the catalogue")
		}
		upgraded = catalogue
	}
}
