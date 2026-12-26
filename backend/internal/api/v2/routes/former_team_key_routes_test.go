// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A key scoped to a team its creator is not in reaches nothing, but it is a key of the organization, which
// the org wall lets in. What it may not do is refused with a 403, never answered as done or as missing.
func TestKeyOfAFormerTeamMember_IsRefusedInsideItsOrganization(t *testing.T) {
	f := setupScopedTokens(t)
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "former-" + uuid.NewString()[:8]}
	trigger := models.RunTrigger{WorkspaceID: f.wsInP.ID, SourceableID: f.wsInQ.ID}
	membership := models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.owner.ID}
	for _, row := range []any{&team, &membership, &trigger} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	key := f.scopedKey(t, "team:"+team.ID.String()+":admin")
	if err := f.h.db.Delete(&membership).Error; err != nil {
		t.Fatal(err)
	}

	for name, req := range map[string]struct {
		method, path string
		body         any
	}{
		"delete a run trigger":     {http.MethodDelete, "/api/v2/run-triggers/" + trigger.ID, nil},
		"read a workspace by name": {http.MethodGet, "/api/v2/organizations/" + f.org.Name + "/workspaces/" + f.wsInP.Name, nil},
		"list state versions":      {http.MethodGet, "/api/v2/workspaces/" + f.wsInP.ID + "/state-versions", nil},
		"verify runner isolation":  {http.MethodPost, "/api/v2/workspaces/" + f.wsInP.ID + "/actions/verify-runner-isolation", map[string]any{}},
	} {
		if rec := f.do(t, key, req.method, req.path, req.body); rec.Code != http.StatusForbidden {
			t.Errorf("%s = %d %s, want 403", name, rec.Code, rec.Body)
		}
	}
	var kept int64
	if err := f.h.db.Model(&models.RunTrigger{}).Where("id = ?", trigger.ID).Count(&kept).Error; err != nil || kept != 1 {
		t.Errorf("the trigger is stored %d times, %v; want it kept", kept, err)
	}

	owner := f.scopedKey(t, "org:"+f.org.ID.String()+":admin")
	if rec := f.do(t, owner, http.MethodDelete, "/api/v2/run-triggers/"+trigger.ID, nil); rec.Code != http.StatusNoContent {
		t.Errorf("an owner's key deletes the trigger = %d %s, want 204", rec.Code, rec.Body)
	}
}
