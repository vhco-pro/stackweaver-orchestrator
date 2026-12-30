// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
)

// A channel's configuration is stored sealed when it is created and when it is changed: the row
// holds none of its values, opens as the document that was sent, and the API answers with it.
func TestNotificationConfigIsStoredSealed(t *testing.T) {
	c := setupChannel(t)
	values := []string{"hooks.example.test", "placeholder-path", "placeholder-value", "sender"}
	assertSealed := func(t *testing.T, row models.AnsibleNotificationTemplate, wantURL string) {
		t.Helper()
		if !coreansible.NotificationConfigSealed(row.Config) {
			t.Fatalf("the row's configuration is not sealed: %s", row.Config)
		}
		for _, value := range values {
			if strings.Contains(string(row.Config), value) {
				t.Errorf("the row holds %q: %s", value, row.Config)
			}
		}
		opened, err := coreansible.OpenNotificationConfig(c.crypto, &row)
		if err != nil || !strings.Contains(string(opened), wantURL) {
			t.Errorf("the stored document is %s, %v, want one with %s", opened, err, wantURL)
		}
	}

	// Changed.
	code, body := c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID,
		patchChannel(`{"config":{"url":"https://hooks.example.test/T000/placeholder-path","username":"sender","headers":{"Authorization":"Bearer placeholder-value"}},"secret":"stored"}`))
	if code != http.StatusOK || !strings.Contains(body, "hooks.example.test/T000/placeholder-path") || !strings.Contains(body, "Bearer placeholder-value") {
		t.Fatalf("PATCH = %d, want 200 with the settings: %s", code, body)
	}
	stored := c.storedChannel(t)
	assertSealed(t, stored, "https://hooks.example.test/T000/placeholder-path")
	legacy.CheckSealed(t, c.crypto, stored.Secret)

	// Created.
	var org models.Organization
	if err := c.db.First(&org, "id = ?", c.channel.OrganizationID).Error; err != nil {
		t.Fatal(err)
	}
	name := "sealed-" + uuid.NewString()
	t.Cleanup(func() {
		c.db.Where("organization_id = ? AND name = ?", org.ID, name).Delete(&models.AnsibleNotificationTemplate{})
	})
	code, body = c.as(t, c.owner, http.MethodPost, "/organizations/"+org.Name+"/ansible/notification-templates",
		`{"data":{"type":"ansible-notification-templates","attributes":{"name":"`+name+`","notification-type":"webhook","config":{"url":"https://hooks.example.test/created/placeholder-path","username":"sender"}}}}`)
	if code != http.StatusCreated || !strings.Contains(body, "hooks.example.test/created/placeholder-path") {
		t.Fatalf("POST = %d, want 201 with the settings: %s", code, body)
	}
	var created models.AnsibleNotificationTemplate
	if err := c.db.First(&created, "organization_id = ? AND name = ?", org.ID, name).Error; err != nil {
		t.Fatal(err)
	}
	assertSealed(t, created, "https://hooks.example.test/created/placeholder-path")
}
