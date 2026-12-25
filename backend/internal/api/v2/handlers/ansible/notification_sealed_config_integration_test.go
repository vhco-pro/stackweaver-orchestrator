// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/datatypes"
)

// storeSealed stores config for the fixture's channel sealed with key, and secret as its secret.
func (c *channelFixture) storeSealed(t *testing.T, key *crypto.CryptoService, config, secret string) {
	t.Helper()
	sealed, err := coreansible.SealNotificationConfig(key, c.channel.OrganizationID, c.channel.ID, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := c.crypto.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.db.Model(&models.AnsibleNotificationTemplate{}).Where("id = ?", c.channel.ID).
		Updates(map[string]any{"type": models.NotificationTypeWebhook, "config": datatypes.JSON(sealed), "secret": encrypted}).Error; err != nil {
		t.Fatal(err)
	}
}

const channelPath = "/ansible/notification-templates/"

func patchChannel(attributes string) string {
	return `{"data":{"type":"ansible-notification-templates","attributes":` + attributes + `}}`
}

// A channel whose stored configuration is sealed answers with its settings, and the rule for a
// kept secret reads the settings, not the stored form.
func TestSealedNotificationConfig_ReadsAsItsSettings(t *testing.T) {
	c := setupChannel(t)
	c.storeSealed(t, c.crypto, `{"url":"https://hooks.example.test/T000/placeholder-path","username":"sender","headers":{"X-A":"1"}}`, "stored")

	code, body := c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID, patchChannel(`{"description":"read back"}`))
	if code != http.StatusOK || !strings.Contains(body, "hooks.example.test/T000/placeholder-path") {
		t.Fatalf("PATCH = %d, want 200 with the channel's settings: %s", code, body)
	}
	if row := c.storedChannel(t); !coreansible.NotificationConfigSealed(row.Config) {
		t.Errorf("an update that names no settings rewrote the stored configuration: %s", row.Config)
	}

	// The same destination with other headers keeps the secret; another destination does not.
	code, body = c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID,
		patchChannel(`{"config":{"url":"https://hooks.example.test/T000/placeholder-path","username":"sender","headers":{"X-A":"2"}}}`))
	if code != http.StatusOK {
		t.Fatalf("PATCH with the same destination = %d: %s", code, body)
	}
	c.storeSealed(t, c.crypto, `{"url":"https://hooks.example.test/T000/placeholder-path","username":"sender"}`, "stored")
	before := string(c.storedChannel(t).Config)
	code, body = c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID,
		patchChannel(`{"config":{"url":"https://other.example.test/a","username":"sender"}}`))
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH with another destination = %d, want 422: %s", code, body)
	}
	if after := string(c.storedChannel(t).Config); after != before {
		t.Errorf("a refused change rewrote the stored configuration")
	}
}

// A channel whose stored configuration cannot be opened answers with no settings at all, keeps its
// other fields editable, and is never overwritten by a save of settings, with or without a secret.
func TestSealedNotificationConfig_UnreadableIsNotOverwritten(t *testing.T) {
	c := setupChannel(t)
	other, err := crypto.NewCryptoService([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	c.storeSealed(t, other, `{"url":"https://hooks.example.test/T000/placeholder-path"}`, "stored")
	before := c.storedChannel(t)

	code, body := c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID, patchChannel(`{"description":"still editable"}`))
	if code != http.StatusOK {
		t.Fatalf("a rename of an unreadable channel = %d: %s", code, body)
	}
	if !strings.Contains(body, `"config":null`) || strings.Contains(body, "hooks.example.test") {
		t.Errorf("the answer for an unreadable channel is not a null configuration: %s", body)
	}
	for name, attributes := range map[string]string{
		"settings":              `{"config":{"url":"https://new.example.test/a"}}`,
		"settings and a secret": `{"config":{"url":"https://new.example.test/a"},"secret":"sent"}`,
		"empty settings":        `{"config":{},"secret":""}`,
	} {
		code, body := c.as(t, c.owner, http.MethodPatch, channelPath+c.channelID, patchChannel(attributes))
		if code != http.StatusConflict {
			t.Errorf("%s: PATCH = %d, want 409: %s", name, code, body)
		}
		row := c.storedChannel(t)
		if string(row.Config) != string(before.Config) || row.Secret != before.Secret {
			t.Errorf("%s: the refused save changed the stored channel", name)
		}
	}
}
