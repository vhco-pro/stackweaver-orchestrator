// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// errRollback ends a case without keeping its rows.
var errRollback = errors.New("rolling the case back")

// A value from before its kind was sealed can look like ciphertext. The first start goes on past one
// when a strict column proves the keys, and refuses when nothing does.
func TestFirstStartDoesNotDependOnOneUnreadableValue(t *testing.T) {
	db := throwaway(t)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	w := seedWorld(t, db)
	right, err := crypto.NewKeyring(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := crypto.NewKeyring(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	user := uuid.New()
	mustExec(t, db, "INSERT INTO users (id, zitadel_subject, email) VALUES (?, ?, ?)", user, user.String(), user.String()+"@test.local")

	for name, plant := range map[string]func(tx *gorm.DB, store storage.Client) string{
		"notification destination": func(tx *gorm.DB, _ storage.Client) string {
			mustExec(t, tx, `INSERT INTO notification_configurations (id, workspace_id, name, destination, url, enabled) VALUES ('nc-unreadable', ?, 'n', 'generic', ?, true)`,
				w.workspace, models.SealedNotificationURLPrefix+"typed")
			return "notification_configurations.url nc-unreadable"
		},
		"Ansible configuration": func(tx *gorm.DB, _ storage.Client) string {
			id := uuid.New()
			mustExec(t, tx, "INSERT INTO ansible_configs (id, project_id, created_by_id, updated_by_id, config_content) VALUES (?, ?, ?, ?, ?)",
				id, w.project, user, user, models.AnsibleConfigSealedPrefix+"typed")
			return "ansible_configs.config_content " + id.String()
		},
		"notification destination without content": func(tx *gorm.DB, _ storage.Client) string {
			mustExec(t, tx, `INSERT INTO notification_configurations (id, workspace_id, name, destination, url, enabled) VALUES ('nc-empty', ?, 'n', 'generic', ?, true)`,
				w.workspace, models.SealedNotificationURLPrefix)
			return "notification_configurations.url nc-empty"
		},
		"Ansible configuration without content": func(tx *gorm.DB, _ storage.Client) string {
			id := uuid.New()
			mustExec(t, tx, "INSERT INTO ansible_configs (id, project_id, created_by_id, updated_by_id, config_content) VALUES (?, ?, ?, ?, ?)",
				id, w.project, user, user, models.AnsibleConfigSealedPrefix)
			return "ansible_configs.config_content " + id.String()
		},
		"plan output": func(tx *gorm.DB, _ storage.Client) string {
			mustExec(t, tx, `INSERT INTO runs (id, workspace_id, status, operation, plan_output) VALUES ('run-unreadable', ?, 'applied', 'plan-and-apply', jsonb_build_object(?::text, 'typed'))`,
				w.workspace, models.PlanOutputSealedKey)
			return "runs.plan_output run-unreadable"
		},
		"plan output without content": func(tx *gorm.DB, _ storage.Client) string {
			mustExec(t, tx, `INSERT INTO runs (id, workspace_id, status, operation, plan_output) VALUES ('run-empty', ?, 'applied', 'plan-and-apply', jsonb_build_object(?::text, ''))`,
				w.workspace, models.PlanOutputSealedKey)
			return "runs.plan_output run-empty"
		},
		"configuration archive": func(tx *gorm.DB, store storage.Client) string {
			mustExec(t, tx, `INSERT INTO configuration_versions (id, workspace_id, status, source, created_at, updated_at) VALUES ('cv-unreadable', ?, 'uploaded', 'tfe-api', now(), now())`, w.workspace)
			key := models.ConfigurationTarballKey("cv-unreadable")
			if err := store.Put(t.Context(), key, bytes.Repeat([]byte("typed123"), 8)); err != nil {
				t.Fatal(err)
			}
			return "configuration archives " + key
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				ring   *crypto.Keyring
				strict bool
				starts bool
			}{
				{"right key", right, true, true},
				{"wrong key", wrong, true, false},
				{"nothing proves the right key", right, false, false},
				{"nothing proves the wrong key", wrong, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					err := db.Transaction(func(tx *gorm.DB) error {
						store := storagetest.NewMemory()
						location := plant(tx, store)
						if tc.strict {
							sealed, err := right.Encrypt("a stored password")
							if err != nil {
								t.Fatal(err)
							}
							credential := models.AnsibleCredential{OrganizationID: w.org, Name: "strict", Type: models.CredentialTypeMachineSSH, Password: sealed}
							if err := tx.Create(&credential).Error; err != nil {
								t.Fatal(err)
							}
						}
						owners, err := ReadOwners(t.Context(), tx)
						if err != nil {
							t.Fatal(err)
						}
						table, id := "configuration_versions", "cv-unreadable"
						if column, row, ok := strings.Cut(location, " "); ok && strings.Contains(column, ".") {
							table, id = strings.Split(column, ".")[0], row
						}
						organization := "organization " + w.org.String()
						if got := owners.Organization(t.Context(), table, "id", id); got != organization {
							t.Errorf("%s belongs to %q", location, got)
						}
						var log bytes.Buffer
						logger.InitWithOptions(logger.Options{Output: &log})
						defer logger.Init("")
						m := &migration{conn: tx, opts: Options{StateCrypto: tc.ring, OpenObjectStore: func(context.Context) (storage.Client, error) { return store, nil }}}
						err = m.checkEncryptionKeys(t.Context())
						if err != nil && !tc.strict && !strings.Contains(err.Error(), location) {
							t.Errorf("the refusal does not name %s: %v", location, err)
						}
						if tc.starts != (err == nil) || err != nil && !errors.Is(err, repository.ErrEncryptionKeyRefused) {
							t.Errorf("%s: the check returned %v", location, err)
						}
						warned := strings.Contains(log.String(), "opens the stored value "+location+" ("+organization+")")
						if warned != tc.starts || strings.Contains(log.String(), "typed") {
							t.Errorf("%s: the log says %s", location, log.String())
						}
						// The value still needs its key after its workspace and project are deleted.
						mustExec(t, tx, "UPDATE workspaces SET deleted_at = now() WHERE id = ?", w.workspace)
						mustExec(t, tx, "UPDATE projects SET deleted_at = now() WHERE id = ?", w.project)
						if got := owners.Organization(t.Context(), table, "id", id); got != organization {
							t.Errorf("%s belongs to %q after the deletion", location, got)
						}
						return errRollback
					})
					if !errors.Is(err, errRollback) {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

// A preparation can already own a captured source while its configuration version is still fetching.
func TestFirstStartChecksThePreparationSource(t *testing.T) {
	db := throwaway(t)
	require.NoError(t, Migrate(t.Context(), db, Options{}))
	w := seedWorld(t, db)
	cv := models.ConfigurationVersion{WorkspaceID: w.workspace, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs"}
	require.NoError(t, db.Create(&cv).Error)
	key := models.ConfigurationCaptureKey(cv.ID, uuid.NewString())
	require.NoError(t, db.Create(&models.Preparation{ConfigurationVersionID: &cv.ID, SourceArchiveKey: key}).Error)
	ring, err := crypto.NewKeyring(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	store := storagetest.NewMemory()
	opts := Options{StateCrypto: ring, OpenObjectStore: func(context.Context) (storage.Client, error) {
		return store, nil
	}}

	err = Migrate(t.Context(), db, opts)
	require.ErrorContains(t, err, "the object store did not return the object")
	require.ErrorContains(t, err, key)

	sealed, err := ring.EncryptAtRest([]byte("captured CDK source"))
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), key, sealed))

	wrong, err := crypto.NewKeyring(bytes.Repeat([]byte{2}, 32))
	require.NoError(t, err)
	opts.StateCrypto = wrong
	err = Migrate(t.Context(), db, opts)
	require.ErrorIs(t, err, repository.ErrEncryptionKeyRefused)
	require.ErrorContains(t, err, key)

	opts.StateCrypto = ring
	require.NoError(t, Migrate(t.Context(), db, opts))
}
