// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A signed-in user who is not a member of a workspace's organization gets the same answer from the
// workspace's state version list as for a workspace that does not exist. A member who may not read
// state is told so.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestStateVersionListAnswer

//go:build integration

package terraform

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestStateVersionListAnswerForAWorkspaceOfAnotherOrganization(t *testing.T) {
	f := setupStateVersionContract(t)
	sfx := uuid.NewString()[:8]
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.workspace.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "svl-out-" + sfx, Email: "svl-out-" + sfx + "@test.local"}
	member := &models.User{ID: uuid.New(), ZitadelSubject: "svl-mem-" + sfx, Email: "svl-mem-" + sfx + "@test.local"}
	membership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: project.OrganizationID, UserID: member.ID}
	for _, row := range []any{outsider, member, membership} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		// Registered after the fixture's cleanup, so it runs first.
		if err := f.db.Where("id = ?", membership.ID).Delete(&models.OrganizationMember{}).Error; err != nil {
			t.Errorf("removing the membership: %v", err)
		}
		if err := f.db.Where("id IN ?", []uuid.UUID{outsider.ID, member.ID}).Delete(&models.User{}).Error; err != nil {
			t.Errorf("removing the users: %v", err)
		}
	})

	existing := "/workspaces/" + f.workspace.ID + "/state-versions"
	missing := "/workspaces/ws-" + sfx + "nosuch00/state-versions"

	missingCode, missingBody := f.call(t, outsider.ID, http.MethodGet, missing, "")
	if missingCode != http.StatusNotFound {
		t.Fatalf("a workspace that does not exist = %d %s, want 404", missingCode, missingBody)
	}
	code, body := f.call(t, outsider.ID, http.MethodGet, existing, "")
	if code != missingCode || string(body) != string(missingBody) {
		t.Errorf("a workspace of another organization = %d %s, want the answer for a workspace that does not exist: %d %s", code, body, missingCode, missingBody)
	}

	// A member of the organization without read access to the workspace is refused, not misled.
	if code, body := f.call(t, member.ID, http.MethodGet, existing, ""); code != http.StatusForbidden {
		t.Errorf("a member without read access = %d %s, want 403", code, body)
	}
	if code, body := f.call(t, f.owner.ID, http.MethodGet, existing, ""); code != http.StatusOK {
		t.Errorf("an owner = %d %s, want 200", code, body)
	}
}
