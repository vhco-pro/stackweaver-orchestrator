// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/stretchr/testify/require"
)

// loseTheOldKey leaves an installation whose old key is gone: half of its values were written since
// under the new key and one value names a key that never was recorded.
func loseTheOldKey(t *testing.T) *installation {
	t.Helper()
	in := newInstallation(t, time.Hour)
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	for _, entry := range columns {
		sealed, err := keyring(t, newKey).Encrypt("still readable")
		require.NoError(t, err)
		in.addValue(entry, sealed, "still readable")
	}
	sealed, err := keyring(t, newKey).EncryptAtRest([]byte("a readable plan"))
	require.NoError(t, err)
	in.addObject("fixed saved plans", sealed, "a readable plan")
	in.ring = keyring(t, newKey)
	return in
}

func (in *installation) dryRun() string {
	in.t.Helper()
	in.out.Reset()
	require.NoError(in.t, in.rotation().Forget(in.t.Context(), ""))
	found := regexp.MustCompile(`--accept-data-loss ([0-9a-f]{64})`).FindStringSubmatch(in.out.String())
	require.Len(in.t, found, 2, in.out.String())
	return found[1]
}

// databaseText is the whole content of the registry's tables, the key record and the passes.
func (in *installation) databaseText() string {
	in.t.Helper()
	tables := map[string]bool{"encryption_keys": true, "encryption_forgotten_values": true, "encryption_reencrypt_runs": true}
	for _, entry := range crypto.EncryptedColumns() {
		tables[entry.Table] = true
	}
	var text strings.Builder
	for table := range tables {
		var rows string
		require.NoError(in.t, in.db.Raw("SELECT COALESCE(string_agg(to_jsonb(r)::text, E'\n' ORDER BY to_jsonb(r)::text), '') FROM \""+table+"\" AS r").Scan(&rows).Error)
		text.WriteString(table + "\n" + rows + "\n")
	}
	lines := strings.Split(text.String(), "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (in *installation) rowCounts() map[string]int64 {
	in.t.Helper()
	counts := map[string]int64{}
	for _, entry := range crypto.EncryptedColumns() {
		var count int64
		require.NoError(in.t, in.db.Table(entry.Table).Count(&count).Error)
		counts[entry.Table] = count
	}
	return counts
}

func TestForgetEmptiesExactlyTheConfirmedValues(t *testing.T) {
	in := loseTheOldKey(t)
	require.ErrorIs(t, repository.UseRecordedEncryptionKey(in.db, in.ring), repository.ErrEncryptionKeyRefused)
	before, objects, rows, database := in.storedValues(), objectBytes(t, in), in.rowCounts(), in.databaseText()

	confirmation := in.dryRun()
	require.Equal(t, database, in.databaseText(), "a dry run changed the database")
	require.Equal(t, objects, objectBytes(t, in))
	require.Contains(t, in.out.String(), "Keys these values name: "+crypto.KeyID(oldKey))
	for _, secret := range before {
		require.NotContains(t, in.out.String(), secret)
	}

	// The key that opens the rest is taken out as well: the list is another one, so nothing happens.
	in.ring = keyring(t, foreignKey)
	require.ErrorIs(t, in.rotation().Forget(t.Context(), confirmation), ErrForgetRefused)
	require.Equal(t, database, in.databaseText())
	in.ring = keyring(t, newKey)

	require.NoError(t, in.rotation().Forget(t.Context(), confirmation))
	require.Equal(t, objects, objectBytes(t, in))
	require.Equal(t, rows, in.rowCounts())
	after, delivery := in.storedValues(), map[string]bool{}
	for _, entry := range crypto.EncryptedColumns() {
		delivery[entry.Table+"."+entry.Column] = entry.DeliverySecret
	}
	for location, stored := range before {
		column := strings.Fields(location)[0]
		_, err := in.ring.Decrypt(stored)
		legacyToken := strings.HasPrefix(location, "vcs_connections.") && !crypto.IsSealedEnvelope(stored)
		if err == nil || delivery[column] || legacyToken {
			require.Equal(t, stored, after[location], location)
		} else {
			require.NotContains(t, after, location)
		}
	}
	// The flag that says a value is encrypted went with the value.
	for _, entry := range crypto.EncryptedColumns() {
		if entry.SelectorColumn == "" {
			continue
		}
		var wrong int64
		require.NoError(t, in.db.Raw("SELECT count(*) FROM \""+entry.Table+"\" WHERE \""+entry.SelectorColumn+"\" AND \""+entry.Column+"\" = ''").Scan(&wrong).Error)
		require.Zero(t, wrong, entry.Table)
	}
	var plans int64
	require.NoError(t, in.db.Raw("SELECT count(*) FROM runs WHERE plan_output IS NULL").Scan(&plans).Error)
	require.EqualValues(t, 2, plans)

	// The installation starts again, and what was given up no longer stops a pass or a retirement.
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, keyring(t, newKey)))
	var state models.EncryptionKey
	require.NoError(t, in.db.Take(&state, "key_id = ?", crypto.KeyID(oldKey)).Error)
	require.NotNil(t, state.ForgottenAt)
	require.NoError(t, in.db.Exec("DELETE FROM vcs_connections").Error)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	in.out.Reset()
	require.NoError(t, in.rotation().Forget(t.Context(), ""))
	require.Contains(t, in.out.String(), "nothing to forget")
}

// Delivery secrets stay unreadable, so an authenticated receiver never gets an unsigned request.
func TestForgetKeepsDeliveriesRefused(t *testing.T) {
	in := loseTheOldKey(t)
	require.NoError(t, in.rotation().Forget(t.Context(), in.dryRun()))
	var requests atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer receiver.Close()
	t.Setenv("STACKWEAVER_ALLOW_PRIVATE_WEBHOOKS", "true")

	var configs []models.NotificationConfiguration
	require.NoError(t, in.db.Find(&configs).Error)
	refused := 0
	notifications := notification.NewService(repository.NewNotificationConfigurationRepository(in.db), in.ring, "")
	for i := range configs {
		if _, err := in.ring.Decrypt(configs[i].Token); err == nil {
			continue
		}
		refused++
		configs[i].URL, configs[i].Destination = receiver.URL, models.NotificationDestinationGeneric
		require.Error(t, notifications.Verify(t.Context(), &configs[i], notification.RunContext{}))
	}
	require.Equal(t, 2, refused)
	var keys []string
	require.NoError(t, in.db.Raw("SELECT hmac_key_encrypted FROM task_results").Scan(&keys).Error)
	for _, key := range keys {
		if _, err := in.ring.Decrypt(key); err == nil {
			continue
		}
		require.Error(t, runtask.NewService(in.ring).Deliver(t.Context(), receiver.URL, key, runtask.Request{}))
	}
	require.Zero(t, requests.Load())
}

func TestForgetRefusesAKeyThatIsNotLost(t *testing.T) {
	in := loseTheOldKey(t)
	confirmation := in.dryRun()
	holder := in.holder(newKey, time.Hour, oldKey)
	before := in.databaseText()
	err := in.rotation().Forget(t.Context(), confirmation)
	require.ErrorIs(t, err, ErrForgetRefused)
	require.ErrorContains(t, err, holder.InstanceID.String())
	require.Equal(t, before, in.databaseText())
}

// The first start of this release refuses an installation whose key was lost earlier. It has no key
// record and no tables for one yet.
func TestForgetBeforeTheFirstRecord(t *testing.T) {
	in := loseTheOldKey(t)
	require.NoError(t, in.db.Exec("DROP TABLE encryption_keys, encryption_key_holders, encryption_reencrypt_runs, encryption_forgotten_values").Error)
	require.NoError(t, in.rotation().Forget(t.Context(), in.dryRun()))
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, in.ring))
	require.Equal(t, crypto.KeyID(newKey), in.ring.SealingKeyID())
}

// A key that no stored value uses any more but that was lost before keys retire stops every start.
// keys forget is its way out, though it has no value to give up.
func TestForgetGivesUpARecordedKeyThatNothingUses(t *testing.T) {
	in := newInstallation(t, time.Hour)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	in.requireUnder(newKey)
	in.ring = keyring(t, newKey)
	record, err := repository.ReadEncryptionKeys(in.db)
	require.NoError(t, err)
	require.Error(t, repository.CheckEncryptionKeys(record, in.ring), "the lost key stops the start")

	digest := in.dryRun()
	require.Contains(t, in.out.String(), crypto.KeyID(oldKey))
	require.NoError(t, in.rotation().Forget(t.Context(), digest))

	record, err = repository.ReadEncryptionKeys(in.db)
	require.NoError(t, err)
	require.NoError(t, repository.CheckEncryptionKeys(record, in.ring))
	for _, key := range record {
		require.Equal(t, key.KeyID == crypto.KeyID(oldKey), key.ForgottenAt != nil, key.KeyID)
	}
	in.out.Reset()
	require.NoError(t, in.rotation().Forget(t.Context(), ""))
	require.Contains(t, in.out.String(), "nothing to forget")
}

// The key that becomes active after a forget is registered last, so a later start needs every other
// key the process holds beside it and never skips one that opens stored data.
func TestForgetRegistersTheNewActiveKeyAfterTheOthers(t *testing.T) {
	in := newInstallation(t, time.Hour)
	extra := bytes.Repeat([]byte{9}, 32)
	in.ring = keyring(t, foreignKey, extra)
	require.NoError(t, in.rotation().Forget(t.Context(), in.dryRun()))

	record, err := repository.ReadEncryptionKeys(in.db)
	require.NoError(t, err)
	seq := map[string]int{}
	for _, key := range record {
		seq[key.KeyID] = int(key.Seq)
		require.Equal(t, key.KeyID == crypto.KeyID(foreignKey), key.Active, key.KeyID)
	}
	require.Greater(t, seq[crypto.KeyID(foreignKey)], seq[crypto.KeyID(extra)])
	require.Error(t, repository.CheckEncryptionKeys(record, keyring(t, foreignKey)), "a start needs the other key")
	require.NoError(t, repository.CheckEncryptionKeys(record, keyring(t, foreignKey, extra)))
}

// An older key that becomes active again follows the key this call registers, so a start needs both.
func TestForgetReactivatedKeyFollowsTheNewPreviousKey(t *testing.T) {
	in := newInstallation(t, time.Hour)
	extra := bytes.Repeat([]byte{9}, 32)
	in.ring = keyring(t, oldKey, extra)
	require.NoError(t, in.rotation().Forget(t.Context(), in.dryRun()))

	record, err := repository.ReadEncryptionKeys(in.db)
	require.NoError(t, err)
	require.Error(t, repository.CheckEncryptionKeys(record, keyring(t, oldKey)), "a start needs the key that was added beside it")
	require.NoError(t, repository.CheckEncryptionKeys(record, keyring(t, oldKey, extra)))
}

// Listing, confirming and giving up a key use one condition: whether the key's check value opens.
func TestForgetListsAKeyWhoseCheckValueDoesNotOpen(t *testing.T) {
	in := newInstallation(t, time.Hour)
	require.NoError(t, in.db.Exec("UPDATE encryption_keys SET check_value = 'sw1:damaged' WHERE key_id = ?", crypto.KeyID(oldKey)).Error)
	digest := in.dryRun()
	require.Contains(t, in.out.String(), crypto.KeyID(oldKey))
	require.NoError(t, in.rotation().Forget(t.Context(), digest))
	var forgotten int64
	require.NoError(t, in.db.Model(&models.EncryptionKey{}).Where("key_id = ? AND forgotten_at IS NOT NULL", crypto.KeyID(oldKey)).Count(&forgotten).Error)
	require.EqualValues(t, 1, forgotten)
}
