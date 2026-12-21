// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The two reads the MCP server added (#1387, AC-08), through the router the server mounts with
// real team tokens: GET /api/v2/plans/:id/changes and GET /api/v2/assessment-results/:id. A team
// with read on the workspace reads both; a team of the same organization without a grant, and a
// token of another organization, read neither.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestMCPReadsThroughTheWall(t *testing.T) {
	f := setupScopedTokens(t)
	done := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	run := models.Run{
		WorkspaceID: f.wsInP.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPlannedAndFinished,
		Assessment: true, CompletedAt: &done,
		PlanOutput: models.PlanOutput{"resource_changes": []any{map[string]any{
			"address": "terraform_data.x", "name": "x", "type": "terraform_data", "mode": "managed",
			"change": map[string]any{"actions": []any{"create"}, "after": map[string]any{"input": "mcp-reads-canary"}},
		}}},
	}
	if err := f.h.db.Create(&run).Error; err != nil {
		t.Fatalf("seed the assessment run: %v", err)
	}

	granted := f.teamToken(t, "read")
	ungranted := f.teamToken(t, "")

	otherOrg := models.Organization{ID: uuid.New(), Name: "mcp-reads-other-" + uuid.NewString()[:8]}
	otherTeam := models.Team{ID: uuid.New(), OrganizationID: otherOrg.ID, Name: "owners"}
	for _, row := range []any{&otherOrg, &otherTeam} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, otherToken, err := f.keys.CreateTeamToken(f.owner.ID, otherTeam.ID, otherOrg.ID, nil)
	if err != nil {
		t.Fatalf("mint the other organization's team token: %v", err)
	}

	for _, path := range []string{"/api/v2/plans/" + run.ID + "/changes", "/api/v2/assessment-results/" + run.ID} {
		if rec := f.do(t, granted, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s with read on the workspace: %d %s", path, rec.Code, rec.Body.String())
		} else if body := rec.Body.String(); strings.Contains(body, "mcp-reads-canary") {
			t.Errorf("GET %s returned a plan value: %s", path, body)
		}
		for name, token := range map[string]string{"same organization, no grant": ungranted, "another organization": otherToken} {
			rec := f.do(t, token, http.MethodGet, path, nil)
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
				t.Errorf("GET %s by %s: %d, want 403 or 404", path, name, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "mcp-reads-canary") || strings.Contains(rec.Body.String(), f.wsInP.Name) {
				t.Errorf("GET %s by %s leaked the run's data: %s", path, name, rec.Body.String())
			}
		}
	}
}
