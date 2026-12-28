// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestOrganizationDeletionRetention(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "retention-"+f.sfx)
	orgs := repository.NewOrganizationRepository(f.db)
	t.Cleanup(func() {
		if purged, err := orgs.Purge(org.ID, true); err != nil {
			t.Errorf("purging test organization: %v", err)
		} else if !purged {
			if _, err := orgs.Remove(org.ID); err != nil {
				t.Errorf("removing test organization: %v", err)
			}
		}
	})
	const attribute = "deletion-retention-days"
	path := "/api/v2/organizations/" + org.Name
	read := func() float64 {
		t.Helper()
		code, body := storedAsSentCall(t, f.router, http.MethodGet, path, f.creator.ID, "")
		if code != 200 {
			t.Fatalf("read = %d (%s)", code, body)
		}
		_, attrs := storedAsSentResource(t, body)
		days, ok := attrs[attribute].(float64)
		if !ok {
			t.Fatalf("missing numeric %s in %s", attribute, body)
		}
		return days
	}
	if got := read(); got != 30 {
		t.Fatalf("default = %v, want 30", got)
	}
	for _, tc := range []struct{ days, status int }{{1, 200}, {0, 422}, {366, 422}, {365, 200}} {
		code, body := storedAsSentCall(t, f.router, http.MethodPatch, path, f.creator.ID,
			storedAsSentDocument(t, "organizations", map[string]any{attribute: tc.days}))
		if code != tc.status {
			t.Fatalf("patch %d = %d (%s), want %d", tc.days, code, body, tc.status)
		}
		want := float64(1)
		if tc.days == 365 {
			want = 365
		}
		if got := read(); got != want {
			t.Fatalf("read after patch %d = %v, want %v", tc.days, got, want)
		}
	}
	project := models.Project{OrganizationID: org.ID, Name: "retained"}
	if err := f.db.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	workspace := models.Workspace{ProjectID: project.ID, Name: "app"}
	if err := f.db.Create(&workspace).Error; err != nil {
		t.Fatal(err)
	}
	if removed, err := repository.NewWorkspaceRepository(f.db).Tombstone(workspace.ID, f.creator.ID); !removed || err != nil {
		t.Fatalf("tombstoning workspace: %t, %v", removed, err)
	}
	var before, after models.Workspace
	if err := f.db.Unscoped().Take(&before, "id = ?", workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	code, body := storedAsSentCall(t, f.router, http.MethodPatch, path, f.creator.ID,
		storedAsSentDocument(t, "organizations", map[string]any{attribute: 1}))
	if code != 200 {
		t.Fatalf("patch = %d (%s)", code, body)
	}
	if err := f.db.Unscoped().Take(&after, "id = ?", workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	if before.PurgeAfter == nil || after.PurgeAfter == nil || !before.PurgeAfter.Equal(*after.PurgeAfter) ||
		before.PurgeAfter.Sub(before.DeletedAt.Time) != 365*24*time.Hour {
		t.Fatalf("workspace deadline before = %v, after = %v", before.PurgeAfter, after.PurgeAfter)
	}
	late := models.Workspace{ProjectID: project.ID, Name: "later"}
	if err := f.db.Create(&late).Error; err != nil {
		t.Fatal(err)
	}
	if removed, err := repository.NewWorkspaceRepository(f.db).Tombstone(late.ID, f.creator.ID); !removed || err != nil {
		t.Fatalf("tombstoning later workspace: %t, %v", removed, err)
	}
	if err := f.db.Unscoped().Take(&late, "id = ?", late.ID).Error; err != nil {
		t.Fatal(err)
	}
	if late.PurgeAfter == nil || late.PurgeAfter.Sub(late.DeletedAt.Time) != 24*time.Hour {
		t.Fatalf("later workspace deadline = %v, want one day", late.PurgeAfter)
	}
	code, body = storedAsSentCall(t, tombstoneDeleteRouter(f), http.MethodDelete, path, f.creator.ID, "")
	if code != 204 {
		t.Fatalf("delete = %d (%s)", code, body)
	}
	var deleted models.Organization
	if err := f.db.Unscoped().Take(&deleted, "id = ?", org.ID).Error; err != nil {
		t.Fatal(err)
	}
	if deleted.PurgeAfter == nil || !deleted.PurgeAfter.Equal(*before.PurgeAfter) {
		t.Fatalf("organization deadline = %v, want existing child deadline %v", deleted.PurgeAfter, before.PurgeAfter)
	}
}
