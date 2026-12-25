// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

func storedNotificationConfig(t *testing.T, db *gorm.DB, id uuid.UUID) string {
	t.Helper()
	return scalar[string](t, db, `SELECT config::text FROM ansible_notification_templates WHERE id = ?`, id)
}

func testKey(t *testing.T, key string) *crypto.CryptoService {
	t.Helper()
	c, err := crypto.NewCryptoService([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestStartSealsStoredNotificationConfigs: a start that is given the key the API reads channel
// configurations with seals every configuration stored unsealed, whatever its shape, for its own
// channel, and leaves sealed ones as they are. A start without that key, as the migrate command's
// is, seals nothing. The state key, which can be another one, is never used for it.
func TestStartSealsStoredNotificationConfigs(t *testing.T) {
	db := throwaway(t)
	migrateBaseline(t, db)
	w := seedWorld(t, db)
	readersKey := testKey(t, "0123456789abcdef0123456789abcdef")
	stateKey := testKey(t, "fedcba9876543210fedcba9876543210")

	configs := map[uuid.UUID]string{
		uuid.New(): `{"url": "https://hooks.example.test/T000/placeholder-path", "headers": {"Authorization": "Bearer placeholder-value"}}`,
		uuid.New(): `{}`,
		uuid.New(): `null`,
		uuid.New(): `{"_stackweaver_sealed": "x", "url": "https://hooks.example.test/a"}`,
	}
	for id, config := range configs {
		mustExec(t, db, `INSERT INTO ansible_notification_templates (id, organization_id, name, type, config)
			VALUES (?, ?, ?, 'webhook', ?::jsonb)`, id, w.org, "channel-"+id.String(), config)
	}
	// More rows than one batch reads, so the step is seen to go on past its first round.
	mustExec(t, db, `INSERT INTO ansible_notification_templates (id, organization_id, name, type, config)
		SELECT uuid_generate_v4(), ?, 'bulk-' || n, 'teams', jsonb_build_object('url', 'https://teams.example.test/' || n)
		FROM generate_series(1, ?) n`, w.org, sealBatch+25)
	// A row without a configuration at all: nothing to seal, and no reason for a start to fail.
	empty := uuid.New()
	mustExec(t, db, `INSERT INTO ansible_notification_templates (id, organization_id, name, type, config)
		VALUES (?, ?, 'no-config', 'webhook', NULL)`, empty, w.org)
	unsealed := func() int64 {
		return scalar[int64](t, db, `SELECT count(*) FROM ansible_notification_templates WHERE config IS NOT NULL AND jsonb_typeof(config) <> 'string'`)
	}

	// The migrate command's start: the state key only.
	if err := Migrate(t.Context(), db, Options{StateCrypto: stateKey}); err != nil {
		t.Fatal(err)
	}
	if got, want := unsealed(), int64(len(configs)+sealBatch+25); got != want {
		t.Fatalf("a start without the readers' key left %d configurations unsealed, want all %d", got, want)
	}

	// The API's own start.
	if err := Migrate(t.Context(), db, Options{StateCrypto: stateKey, NotificationCrypto: readersKey}); err != nil {
		t.Fatal(err)
	}
	if got := unsealed(); got != 0 {
		t.Fatalf("%d configurations are still unsealed after the API's start", got)
	}
	if isNull := scalar[bool](t, db, `SELECT config IS NULL FROM ansible_notification_templates WHERE id = ?`, empty); !isNull {
		t.Errorf("a row without a configuration got one")
	}
	sealed := map[uuid.UUID]string{}
	for id, want := range configs {
		stored := storedNotificationConfig(t, db, id)
		row := &models.AnsibleNotificationTemplate{ID: id, OrganizationID: w.org, Config: []byte(stored)}
		opened, err := ansible.OpenNotificationConfig(readersKey, row)
		if err != nil {
			t.Fatalf("the configuration of %s does not open with the readers' key: %v", id, err)
		}
		if same := scalar[bool](t, db, `SELECT ?::jsonb = ?::jsonb`, string(opened), want); !same {
			t.Errorf("the configuration of %s opens as %s, want %s", id, opened, want)
		}
		if _, err := ansible.OpenNotificationConfig(stateKey, row); err == nil {
			t.Errorf("the configuration of %s opens with the state key", id)
		}
		sealed[id] = stored
	}

	// A further start leaves a sealed configuration as it is.
	if err := Migrate(t.Context(), db, Options{StateCrypto: stateKey, NotificationCrypto: readersKey}); err != nil {
		t.Fatal(err)
	}
	for id, before := range sealed {
		if after := storedNotificationConfig(t, db, id); after != before {
			t.Errorf("a further start rewrote the configuration of %s", id)
		}
	}
}
