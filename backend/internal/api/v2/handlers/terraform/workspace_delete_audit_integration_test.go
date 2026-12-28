// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Every route that deletes a workspace records the same event: by organization and name, by id
// (the route go-tfe and the provider use), and the two safe-delete forms.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestWorkspaceDeleteIsRecorded

//go:build integration

package terraform

import (
	"context"
	"net/http"
	"reflect"
	"sync"
	"testing"

	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// keptEvents is a recorder that keeps what it is given.
type keptEvents struct {
	mu     sync.Mutex
	events []coreaudit.Event
}

func (k *keptEvents) Record(_ context.Context, ev coreaudit.Event) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.events = append(k.events, ev)
	return nil
}

func (k *keptEvents) RecordAll(ctx context.Context, events []coreaudit.Event) error {
	for _, ev := range events {
		_ = k.Record(ctx, ev)
	}
	return nil
}

func (k *keptEvents) WithTx(*gorm.DB) coreaudit.Recorder { return k }

func (k *keptEvents) take() []coreaudit.Event {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := k.events
	k.events = nil
	return out
}

func TestWorkspaceDeleteIsRecordedOnEveryRoute(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	kept := &keptEvents{}
	f.h.recorder = kept

	workspace := func(t *testing.T) *models.Workspace {
		t.Helper()
		sfx := uuid.NewString()[:8]
		ws := &models.Workspace{ID: "ws-" + sfx + "9990000", ProjectID: f.project.ID, Name: "audit-" + sfx}
		if err := f.db.Create(ws).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Unscoped().Where("id = ?", ws.ID).Delete(&models.Workspace{}).Error; err != nil {
				t.Errorf("removing workspace %s: %v", ws.ID, err)
			}
		})
		return ws
	}
	byName := "/organizations/" + f.org.Name + "/workspaces/"
	for route, request := range map[string]func(ws *models.Workspace) (string, string){
		"by name": func(ws *models.Workspace) (string, string) { return http.MethodDelete, byName + ws.Name },
		"by id":   func(ws *models.Workspace) (string, string) { return http.MethodDelete, "/workspaces/" + ws.ID },
		"safe delete by name": func(ws *models.Workspace) (string, string) {
			return http.MethodPost, byName + ws.Name + "/actions/safe-delete"
		},
		"safe delete by id": func(ws *models.Workspace) (string, string) {
			return http.MethodPost, "/workspaces/" + ws.ID + "/actions/safe-delete"
		},
	} {
		t.Run(route, func(t *testing.T) {
			ws := workspace(t)
			var team models.Team
			if err := f.db.Take(&team, "organization_id = ? AND name = ?", f.org.ID, "owners").Error; err != nil {
				t.Fatal(err)
			}
			rows := []any{
				&models.StateVersion{WorkspaceID: ws.ID, Version: 1},
				&models.StateVersion{WorkspaceID: ws.ID, Version: 2},
				&models.ConfigurationVersion{WorkspaceID: ws.ID},
				&models.Run{WorkspaceID: ws.ID, Status: models.RunStatusPlannedAndFinished},
				&models.Variable{WorkspaceID: ws.ID, Key: "region", Value: "test"},
				&models.TeamWorkspaceAccess{WorkspaceID: ws.ID, TeamID: team.ID},
			}
			snapshots := make([]any, 0, len(rows))
			for _, row := range rows {
				if err := f.db.Create(row).Error; err != nil {
					t.Fatalf("creating %T: %v", row, err)
				}
				id := reflect.ValueOf(row).Elem().FieldByName("ID").Interface()
				before := reflect.New(reflect.TypeOf(row).Elem()).Interface()
				if err := f.db.Take(before, "id = ?", id).Error; err != nil {
					t.Fatalf("reading %T: %v", row, err)
				}
				snapshots = append(snapshots, before)
			}
			kept.take()
			method, path := request(ws)
			if code := wsAuthzReq(t, f, method, path, "", f.owner.ID); code != http.StatusNoContent {
				t.Fatalf("%s %s = %d, want 204", method, path, code)
			}
			events := kept.take()
			if len(events) != 1 {
				t.Fatalf("the delete recorded %d events, want one: %+v", len(events), events)
			}
			ev := events[0]
			if ev.Action != "delete" || ev.ResourceType != "workspace" || ev.ResourceRef == nil || *ev.ResourceRef != ws.ID ||
				ev.OrganizationID == nil || *ev.OrganizationID != f.org.ID || ev.ProjectID == nil || *ev.ProjectID != f.project.ID ||
				ev.Details["resource_name"] != ws.Name {
				t.Errorf("recorded %+v, want the delete of workspace %s (%s) in its organization and project", ev, ws.ID, ws.Name)
			}

			var stored models.Workspace
			if err := f.db.Unscoped().Take(&stored, "id = ?", ws.ID).Error; err != nil || !stored.DeletedAt.Valid ||
				stored.DeletedBy == nil || *stored.DeletedBy != f.owner.ID {
				t.Errorf("workspace tombstone with the delete actor missing: %v", err)
			}
			for _, before := range snapshots {
				id := reflect.ValueOf(before).Elem().FieldByName("ID").Interface()
				after := reflect.New(reflect.TypeOf(before).Elem()).Interface()
				if err := f.db.Take(after, "id = ?", id).Error; err != nil || !reflect.DeepEqual(before, after) {
					t.Errorf("delete changed %T %v: %v", before, id, err)
				}
			}

			// A delete that removes nothing records nothing: the workspace is gone.
			if code := wsAuthzReq(t, f, method, path, "", f.owner.ID); code == http.StatusNoContent {
				t.Errorf("the second %s %s = 204", method, path)
			}
			if again := kept.take(); len(again) != 0 {
				t.Errorf("a delete of a workspace that is gone recorded %+v", again)
			}
		})
	}

	// A refused delete records nothing.
	ws := workspace(t)
	kept.take()
	if code := wsAuthzReq(t, f, http.MethodDelete, "/workspaces/"+ws.ID, "", f.outsider.ID); code == http.StatusNoContent {
		t.Fatalf("an outsider's delete = 204")
	}
	if events := kept.take(); len(events) != 0 {
		t.Errorf("a refused delete recorded %+v", events)
	}
}
