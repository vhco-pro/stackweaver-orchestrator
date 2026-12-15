// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A notification template PATCH writes only what it names, under the row's lock (#1330, D2): an
// omitted description is kept, and a channel configuration another writer changed is not reverted.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestNotificationUpdate'

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func (f *requestContractFixture) storedChannel(t *testing.T) models.AnsibleNotificationTemplate {
	t.Helper()
	var row models.AnsibleNotificationTemplate
	if err := f.db.First(&row, "id = ?", f.channelID).Error; err != nil {
		t.Fatalf("reading the notification template: %v", err)
	}
	return row
}

// AC-07: a rename that omits description keeps it.
func TestNotificationUpdate_KeepsAnOmittedDescription(t *testing.T) {
	f := setupRequestContract(t)
	if err := f.db.Exec("UPDATE ansible_notification_templates SET description = 'kept' WHERE id = ?", f.channelID).Error; err != nil {
		t.Fatal(err)
	}
	code, _, body := f.call(t, http.MethodPatch, "/ansible/notification-templates/"+f.channelID,
		`{"data":{"type":"ansible-notification-templates","attributes":{"name":"renamed channel"}}}`)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	row := f.storedChannel(t)
	if row.Name != "renamed channel" || row.Description != "kept" {
		t.Errorf("name %q description %q, want the rename and the description kept", row.Name, row.Description)
	}
}

// AC-07: a rename behind a concurrent configuration change keeps the new configuration.
func TestNotificationUpdate_KeepsAConcurrentConfig(t *testing.T) {
	f := setupRequestContract(t)

	holder := holdRow(t, f.db, "ansible_notification_templates", f.channelID, `config = '{"url":"https://example.test/other"}'`)
	var code int
	var body []byte
	done := inBackground(func() {
		code, _, body = f.call(t, http.MethodPatch, "/ansible/notification-templates/"+f.channelID,
			`{"data":{"type":"ansible-notification-templates","attributes":{"name":"renamed behind a config change","description":""}}}`)
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	row := f.storedChannel(t)
	if row.Name != "renamed behind a config change" {
		t.Errorf("name %q, want the rename", row.Name)
	}
	if !strings.Contains(string(row.Config), "example.test/other") {
		t.Errorf("config %s, want the concurrent writer's", row.Config)
	}
}
