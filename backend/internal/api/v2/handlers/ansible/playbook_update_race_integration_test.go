// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A playbook PATCH writes only what it names, under the playbook's lock: a snapshot the sync
// machinery publishes while the edit is in flight is never rolled back (#1330, D2).
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestPlaybookUpdate'

//go:build integration

package ansible

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// AC-03: a description edit behind a concurrent snapshot publication keeps the publication.
func TestPlaybookUpdate_KeepsAConcurrentSnapshotPublication(t *testing.T) {
	f := setupNeighbourScope(t)
	snapshot := uuid.New()

	holder := holdRow(t, f.db, "ansible_playbooks", f.playbook,
		"published_snapshot_id = ?, published_snapshot_sequence = 7, last_snapshot_sequence = 7", snapshot)
	var code int
	var body []byte
	done := inBackground(func() {
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/playbooks/"+f.playbook,
			neighbourDocument(t, "ansible-playbooks", map[string]any{"description": "edited"}, nil, nil))
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d, want 200 (%s)", code, body)
	}
	var row models.AnsiblePlaybook
	if err := f.db.First(&row, "id = ?", f.playbook).Error; err != nil {
		t.Fatal(err)
	}
	if row.Description != "edited" {
		t.Errorf("description %q, want edited", row.Description)
	}
	if row.PublishedSnapshotID == nil || *row.PublishedSnapshotID != snapshot || row.PublishedSnapshotSequence != 7 || row.LastSnapshotSequence != 7 {
		t.Errorf("snapshot columns %v %d %d, want the holder's publication kept", row.PublishedSnapshotID, row.PublishedSnapshotSequence, row.LastSnapshotSequence)
	}

	rec := recordSQL(t, f.db)
	if code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/playbooks/"+f.playbook,
		neighbourDocument(t, "ansible-playbooks", map[string]any{"name": "renamed-" + uuid.NewString()[:6]}, nil, nil)); code != http.StatusOK {
		t.Fatalf("PATCH name = %d (%s)", code, body)
	}
	if got := rec.updatedColumns("ansible_playbooks"); !reflect.DeepEqual(got, [][]string{{"name", "updated_at"}}) {
		t.Errorf("UPDATE columns %v, want [[name updated_at]]", got)
	}
}
