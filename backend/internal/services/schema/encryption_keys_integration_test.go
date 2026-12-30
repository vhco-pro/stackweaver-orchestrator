// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
)

func TestMigrationChecksRequiredEncryptionKeys(t *testing.T) {
	db := throwaway(t)
	first := bytes.Repeat([]byte{1}, 32)
	second := bytes.Repeat([]byte{2}, 32)
	third := bytes.Repeat([]byte{3}, 32)
	newRing := func(t *testing.T, want []byte, held ...[]byte) *crypto.Keyring {
		t.Helper()
		ring, err := crypto.NewKeyring(want, held...)
		if err != nil {
			t.Fatal("constructing the test keyring")
		}
		return ring
	}
	if err := Migrate(t.Context(), db, Options{StateCrypto: newRing(t, first)}); err != nil {
		t.Fatal("migrating with the original encryption key")
	}
	if err := Migrate(t.Context(), db, Options{StateCrypto: newRing(t, first, second, third)}); err != nil {
		t.Fatal("registering two keys for a later rotation")
	}
	if !scalar[bool](t, db, "SELECT to_regclass('encryption_keys') IS NOT NULL") {
		t.Fatal("the initial migration did not create an encryption key record")
	}
	if got := scalar[int](t, db, "SELECT count(*) FROM encryption_keys"); got != 3 {
		t.Fatalf("the key record has %d rows, want 3", got)
	}
	// Promotion itself is tested in T12. Here the second registered key is already active.
	mustExec(t, db, "UPDATE encryption_keys SET active = false WHERE active")
	if err := db.Exec("UPDATE encryption_keys SET active = true WHERE key_id = ?", crypto.KeyID(second)).Error; err != nil {
		t.Fatal("activating the second registered key")
	}

	for _, tc := range []struct {
		name      string
		want      []byte
		held      [][]byte
		wantError bool
	}{
		{name: "all keys", want: third, held: [][]byte{first, second}},
		{name: "only a later key missing", want: first, held: [][]byte{second}},
		{name: "active key missing", want: third, held: [][]byte{first}, wantError: true},
		{name: "earlier key missing", want: second, held: [][]byte{third}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ring := newRing(t, tc.want, tc.held...)
			err := Migrate(t.Context(), db, Options{StateCrypto: ring})
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "ENCRYPTION_KEY") ||
					!strings.Contains(err.Error(), "keys") {
					t.Fatal("expected a refusal naming ENCRYPTION_KEY and the keys commands")
				}
				return
			}
			if err != nil {
				t.Fatal("migration refused a keyring that holds the required keys")
			}
			if ring.SealingKeyID() != crypto.KeyID(second) {
				t.Fatal("the process did not select the recorded active key")
			}
		})
	}
}

func TestMigrationRequiresPreviousKeyThatOpenedInitialEvidence(t *testing.T) {
	db := throwaway(t)
	previous := make([]byte, 32)
	rand.Read(previous)
	ansibleKey := hex.EncodeToString(previous)
	config := map[string]string{"DEV_INSECURE_KEY": "1", "ANSIBLE_ENCRYPTION_KEY": ansibleKey}
	first, err := encryptionkey.Build(func(name string) string { return config[name] })
	if err != nil {
		t.Fatal("building the initial keyring")
	}
	former, err := encryptionkey.Build(func(name string) string {
		if name == "ENCRYPTION_KEY" {
			return ansibleKey
		}
		return ""
	})
	if err != nil {
		t.Fatal("building the former Ansible keyring")
	}
	sealed, err := former.Keyring.Encrypt("credential fixture")
	if err != nil {
		t.Fatal("sealing the initial credential evidence")
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{Name: "previous-key-proof"}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal("seeding the organization")
	}
	if err := db.Create(&models.AnsibleCredential{OrganizationID: org.ID, Name: "fixture", Type: models.CredentialTypeMachineSSH, Password: sealed}).Error; err != nil {
		t.Fatal("seeding the initial credential evidence")
	}
	if err := Migrate(t.Context(), db, Options{StateCrypto: first.Keyring}); err != nil {
		t.Fatal("migrating with both keys")
	}
	delete(config, "ANSIBLE_ENCRYPTION_KEY")
	restart, err := encryptionkey.Build(func(name string) string { return config[name] })
	if err != nil {
		t.Fatal("building the restart keyring")
	}
	if err := Migrate(t.Context(), db, Options{StateCrypto: restart.Keyring}); err == nil ||
		!strings.Contains(err.Error(), "the encryption key record") {
		t.Fatal("the restart did not refuse the missing key that opened the initial evidence")
	}
}

// A project map that is a JSON null holds nothing, and must not stop a start whose key is right.
func TestMigrationSamplesCarriedArtifactsWithANullProject(t *testing.T) {
	db := throwaway(t)
	ring, err := crypto.NewKeyring(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal("constructing the test keyring")
	}
	// No process has recorded a key yet, which is when the first start samples the stored values.
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal("migrating a new database")
	}
	w := seedWorld(t, db)
	node, run, step := uuid.New(), uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO ansible_workflow_nodes (id, workflow_id, node_type, identifier) VALUES (?, ?, 'approval', 'gate')`, node, w.workflow)
	mustExec(t, db, `INSERT INTO ansible_workflow_jobs (id, workflow_id, name, status, started_at) VALUES (?, ?, 'nightly #1', 'running', now())`, run, w.workflow)
	mustExec(t, db, `INSERT INTO ansible_workflow_node_jobs (id, workflow_job_id, node_id, status, started_at, carried_artifacts, secret_carried_artifacts)
		VALUES (?, ?, ?, 'running', now(), '{"project": null}'::jsonb, '{"project": null}'::jsonb)`, step, run, node)
	if err := Migrate(t.Context(), db, Options{StateCrypto: ring}); err != nil {
		t.Fatalf("a null project map stopped the start: %v", err)
	}
}
