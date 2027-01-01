// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // G501: the checksum a state version stores
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

var (
	oldKey     = bytes.Repeat([]byte{1}, 32)
	newKey     = bytes.Repeat([]byte{2}, 32)
	foreignKey = bytes.Repeat([]byte{3}, 32)
)

// installation is a migrated private database and an object store in which every registry entry holds
// one value under the old key and one legacy value. The new key is the active one.
type installation struct {
	t     *testing.T
	db    *gorm.DB
	store *storagetest.Memory
	ring  *crypto.Keyring
	out   *bytes.Buffer
	// values holds the plaintext of every sealed value by location, and objects by key.
	values  map[string]string
	objects map[string]string
}

func keyring(t *testing.T, seal []byte, open ...[]byte) *crypto.Keyring {
	t.Helper()
	ring, err := crypto.NewKeyring(seal, open...)
	require.NoError(t, err)
	return ring
}

func legacyCiphertext(t *testing.T, key []byte, plain string) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil))
}

// newInstallation migrates with the old key, fills the registry and makes the new key active, as a
// promotion that happened age ago.
func newInstallation(t *testing.T, age time.Duration) *installation {
	t.Helper()
	db, _ := schematest.StartupDatabase(t)
	old := keyring(t, oldKey)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: old}))
	in := &installation{
		t: t, db: db, store: storagetest.NewMemory(), ring: keyring(t, newKey, oldKey), out: &bytes.Buffer{},
		values: map[string]string{}, objects: map[string]string{},
	}
	require.NoError(t, db.Exec("DELETE FROM platform_secrets").Error)
	columns, err := presentColumns(t.Context(), db)
	require.NoError(t, err)
	require.Len(t, columns, len(crypto.EncryptedColumns()))
	for _, entry := range columns {
		plain := "column " + entry.Table + "." + entry.Column
		sealed, err := old.Encrypt(plain + " under the old key")
		require.NoError(t, err)
		in.addValue(entry, sealed, plain+" under the old key")
		in.addValue(entry, legacyCiphertext(t, oldKey, plain+" in legacy form"), plain+" in legacy form")
	}
	for _, entry := range crypto.SealedObjects() {
		sealed, err := old.EncryptAtRest([]byte(entry.Kind + " under the old key"))
		require.NoError(t, err)
		in.addObject(entry.Kind, sealed, entry.Kind+" under the old key")
		in.addObject(entry.Kind, []byte(legacyCiphertext(t, oldKey, entry.Kind+" in legacy form")), entry.Kind+" in legacy form")
	}
	in.promote(age)
	require.NoError(t, repository.UseRecordedEncryptionKey(db, in.ring))
	return in
}

// promote registers the new key and makes it the active one.
func (in *installation) promote(age time.Duration) {
	in.t.Helper()
	record, err := repository.ReadEncryptionKeys(in.db)
	require.NoError(in.t, err)
	require.NoError(in.t, repository.RegisterEncryptionKeys(in.db, record, in.ring))
	in.activate(newKey, age)
}

func (in *installation) activate(key []byte, age time.Duration) {
	in.t.Helper()
	require.NoError(in.t, in.db.Exec("UPDATE encryption_keys SET active = false, promoted_at = promoted_at - interval '1 day' WHERE active").Error)
	require.NoError(in.t, in.db.Exec("UPDATE encryption_keys SET active = true, promoted_at = clock_timestamp() - ? * interval '1 second' WHERE key_id = ?",
		age.Seconds(), crypto.KeyID(key)).Error)
}

func (in *installation) rotation() *Rotation {
	return &Rotation{DB: in.db, Store: in.store, Ring: in.ring, Out: in.out}
}

// holder registers a live process that seals with key since age ago.
func (in *installation) holder(key []byte, age time.Duration, holds ...[]byte) models.EncryptionKeyHolder {
	in.t.Helper()
	now := time.Now().UTC()
	ids := []string{crypto.KeyID(key)}
	for _, held := range holds {
		ids = append(ids, crypto.KeyID(held))
	}
	row := models.EncryptionKeyHolder{
		InstanceID: uuid.New(), Component: "api", KeyIDs: ids, WantedKeyID: ids[0], SealingKeyID: ids[0],
		SealingSince: now.Add(-age), SeenAt: now,
	}
	require.NoError(in.t, in.db.Create(&row).Error)
	return row
}

// document wraps a ciphertext the way entry's column stores it.
func document(t *testing.T, entry crypto.EncryptedColumn, sealed string) (stored, member string) {
	t.Helper()
	encode := func(v any) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return string(raw)
	}
	switch entry.Format {
	case crypto.SealedJSONMembers:
		return encode(map[string]any{"secret": sealed, "blank": ""}), "secret"
	case crypto.SealedCarriedArtifacts:
		return encode(map[string]any{"project": map[string]any{
			"token": map[string]any{"sealed": sealed, "secret": true}, "open": map[string]any{"value": 1},
		}}), "project/token"
	case crypto.SealedNotificationConfig:
		return encode(ansible.SealedNotificationConfigPrefix + sealed), ""
	case crypto.SealedPlanOutput:
		return encode(map[string]any{models.PlanOutputSealedKey: sealed, models.PlanOutputHasChangesKey: true}), ""
	case crypto.SealedPrefixedText:
		return entry.Prefix + sealed, ""
	default:
		return sealed, ""
	}
}

func (in *installation) addValue(entry column, sealed, plain string) string {
	in.t.Helper()
	stored, member := document(in.t, entry.EncryptedColumn, sealed)
	id := in.insert(entry, stored)
	location := storedColumn{entry: entry, RowID: id}.location(member)
	in.values[location] = plain
	return location
}

// insert adds a row with the stored value and the least the table's other columns accept. Foreign
// keys are off for the statement: the rows stand on their own.
func (in *installation) insert(entry column, stored string) string {
	in.t.Helper()
	var columns []struct {
		ColumnName, UdtName, IsNullable string
		ColumnDefault                   *string
		CharacterMaximumLength          *int
	}
	require.NoError(in.t, in.db.Raw(`SELECT column_name, udt_name, is_nullable, column_default, character_maximum_length
		FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? ORDER BY ordinal_position`, entry.Table).Scan(&columns).Error)
	names, places, args := []string{}, []string{}, []any{}
	add := func(name, udt string, value any) {
		names, places, args = append(names, fmt.Sprintf("%q", name)), append(places, fmt.Sprintf("CAST(? AS %q)", udt)), append(args, value)
	}
	for _, col := range columns {
		key := col.ColumnName == entry.RowKey()
		switch {
		case col.ColumnName == entry.Column:
			add(col.ColumnName, col.UdtName, stored)
			continue
		case entry.Table == "job_secret_records" && col.ColumnName == "run_id":
			add(col.ColumnName, col.UdtName, "run-"+uuid.NewString()[:16])
			continue
		case entry.Table == "job_secret_records" && col.ColumnName == "phase":
			add(col.ColumnName, col.UdtName, "plan")
			continue
		case col.ColumnName == entry.SelectorColumn:
			add(col.ColumnName, col.UdtName, "true")
			continue
		case !key && (col.IsNullable == "YES" || col.ColumnDefault != nil), key && col.ColumnDefault != nil:
			continue
		}
		var value string
		switch col.UdtName {
		case "uuid":
			value = uuid.NewString()
		case "varchar", "text", "bpchar":
			value = strings.ReplaceAll(uuid.NewString(), "-", "")
			if col.CharacterMaximumLength != nil {
				value = value[:min(len(value), *col.CharacterMaximumLength)]
			}
		case "bool":
			value = "false"
		case "timestamptz", "timestamp":
			value = "2026-01-01T00:00:00Z"
		case "json", "jsonb":
			value = "{}"
		case "bytea":
			value = `\x00`
		default:
			value = "1"
		}
		add(col.ColumnName, col.UdtName, value)
	}
	var id string
	require.NoError(in.t, in.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL session_replication_role = replica").Error; err != nil {
			return err
		}
		return tx.Raw(fmt.Sprintf("INSERT INTO %q (%s) VALUES (%s) RETURNING %q::text", entry.Table,
			strings.Join(names, ", "), strings.Join(places, ", "), entry.RowKey()), args...).Scan(&id).Error
	}), "inserting into %s", entry.Table)
	return id
}

// addObject stores one object of a kind where its key rule puts it.
func (in *installation) addObject(kind string, stored []byte, plain string) string {
	in.t.Helper()
	id := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	digest := sha256.Sum256([]byte(plain))
	var key string
	switch kind {
	case "legacy state":
		key = models.StateObjectKey("ws-"+id, 7)
		sum := md5.Sum([]byte(plain)) //nolint:gosec // G401: see the import
		in.state("ws-"+id, 7, nil, hex.EncodeToString(sum[:]), nil)
	case "published state":
		publication := uuid.New()
		key = models.PublishedStateObjectKey("ws-"+id, publication)
		in.state("ws-"+id, 8, &publication, "", digest[:])
	case "kept state parts":
		key = models.KeptStatePartKey("ws-"+id, uuid.New(), 0)
	case "configuration archives":
		key = models.ConfigurationTarballKey("cv-" + id)
	case "configuration captures":
		key = models.ConfigurationCaptureKey("cv-"+id, "upload")
	case "playbook captures":
		key = ansible.PlaybookCaptureKey(uuid.New(), uuid.New())
	case "fixed playbook snapshots":
		key = ansible.PlaybookSnapshotKey(uuid.New())
	case "bound saved plans":
		key = (&models.RunnerPlanArtifact{ID: uuid.New(), RunID: "run-" + id}).ObjectKey()
	case "fixed saved plans":
		key = models.RunPlanFileKey("run-" + id)
	case "plan module archives":
		key = models.PlanModulesObjectKey("run-"+id, 1, hex.EncodeToString(digest[:]))
	case "private plan JSON":
		key = models.RunPrivatePlanJSONKey("run-"+id, hex.EncodeToString(digest[:]))
	case "private apply diagnostics":
		key = runnercontract.PrivateDiagnosticExcerptKey("run-"+id, "apply", 1)
	default:
		in.t.Fatalf("no fixture for the object kind %q", kind)
	}
	require.Equal(in.t, kind, schema.SealedObjectKind(key), "the key %s", key)
	require.NoError(in.t, in.store.Put(in.t.Context(), key, stored))
	in.objects[key] = plain
	return key
}

func (in *installation) state(workspace string, version int, publication *uuid.UUID, md5sum string, digest []byte) {
	in.t.Helper()
	require.NoError(in.t, in.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL session_replication_role = replica").Error; err != nil {
			return err
		}
		return tx.Create(&models.StateVersion{WorkspaceID: workspace, Version: version, PublicationID: publication, MD5: md5sum, ObjectDigest: digest, Size: 1}).Error
	}))
}

// storedValues returns every sealed value of the installation by location.
func (in *installation) storedValues() map[string]string {
	in.t.Helper()
	stored := map[string]string{}
	columns, err := presentColumns(in.t.Context(), in.db)
	require.NoError(in.t, err)
	for _, entry := range columns {
		require.NoError(in.t, visitColumn(in.t.Context(), in.db, entry, "", func(row storedColumn) error {
			return row.values(func(member, sealed string) error {
				stored[row.location(member)] = sealed
				return nil
			})
		}))
	}
	return stored
}

// requireUnder asserts that every value and object is under key's ID and opens to its plaintext.
func (in *installation) requireUnder(key []byte) {
	in.t.Helper()
	ring := keyring(in.t, key)
	stored := in.storedValues()
	require.ElementsMatch(in.t, slices.Collect(maps.Keys(in.values)), slices.Collect(maps.Keys(stored)))
	for location, plain := range in.values {
		opened, err := ring.Decrypt(stored[location])
		require.NoError(in.t, err, location)
		require.Equal(in.t, plain, opened, location)
		require.True(in.t, ring.UnderSealingKey(stored[location]), location)
	}
	for key, plain := range in.objects {
		data, err := in.store.Get(in.t.Context(), key)
		require.NoError(in.t, err, key)
		opened, err := ring.DecryptAtRest(data, nil)
		require.NoError(in.t, err, key)
		require.Equal(in.t, plain, string(opened), key)
		require.True(in.t, ring.UnderSealingKey(string(data)), key)
	}
}

// lastPass returns the newest recorded pass.
func (in *installation) lastPass() models.EncryptionReencryptRun {
	in.t.Helper()
	var run models.EncryptionReencryptRun
	require.NoError(in.t, in.db.Order("started_at DESC").Take(&run).Error)
	return run
}

// unconditional is a store that accepts a conditional overwrite and ignores its condition, as the
// bundled Garage does.
type unconditional struct{ *storagetest.Memory }

func (s unconditional) PutIfMatch(ctx context.Context, key string, data []byte, _ string) error {
	return s.Put(ctx, key, data)
}

func (s unconditional) PutStreamIfMatch(ctx context.Context, key string, body io.ReadSeeker, size int64, _ string) error {
	return s.PutStream(ctx, key, body, size)
}

var _ storage.Client = unconditional{}
