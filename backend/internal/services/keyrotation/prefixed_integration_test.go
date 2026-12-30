// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

// releasedKey is the key of the legacy fixtures, which release 5.195.0 wrote.
var releasedKey = make([]byte, 32)

const (
	ansibleConfigColumn   = "ansible_configs.config_content"
	notificationURLColumn = "notification_configurations.url"
)

// releasedInstallation is an installation with the released key alone and no key record yet, as an
// earlier release leaves it. Every prefixed column holds one plaintext row from before it was sealed
// and one row that the earlier release sealed.
func releasedInstallation(t *testing.T) (in *installation, plain, sealed map[string]string) {
	t.Helper()
	db, _ := schematest.StartupDatabase(t)
	ring := keyring(t, releasedKey)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))
	require.NoError(t, db.Exec("DROP TABLE encryption_keys, encryption_key_holders, encryption_reencrypt_runs, encryption_forgotten_values, platform_secrets").Error)
	in = &installation{t: t, db: db, store: storagetest.NewMemory(), ring: ring, out: &bytes.Buffer{}}
	plain, sealed = map[string]string{}, map[string]string{}
	for _, name := range []string{ansibleConfigColumn, notificationURLColumn} {
		plain[name] = in.insert(in.entry(name), legacy.Values(t)[name].Plaintext)
		sealed[name] = in.insert(in.entry(name), legacy.Values(t)[name].Ciphertext)
	}
	return in, plain, sealed
}

func (in *installation) entry(name string) column {
	in.t.Helper()
	columns, err := presentColumns(in.t.Context(), in.db)
	require.NoError(in.t, err)
	at := slices.IndexFunc(columns, func(c column) bool { return c.Table+"."+c.Column == name })
	require.GreaterOrEqual(in.t, at, 0, name)
	return columns[at]
}

func (in *installation) raw(name, id string) string {
	in.t.Helper()
	entry := in.entry(name)
	var stored string
	require.NoError(in.t, in.db.Raw("SELECT COALESCE(\""+entry.Column+"\"::text, '') FROM \""+entry.Table+"\" WHERE id::text = ?", id).Scan(&stored).Error)
	return stored
}

// start is what a start of the API does to these columns: the migration and the sealing after it.
func (in *installation) start() {
	in.t.Helper()
	models.SetPlanOutputSealer(in.ring)
	in.t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
	require.NoError(in.t, schema.Migrate(in.t.Context(), in.db, schema.Options{
		StateCrypto: in.ring, NotificationCrypto: in.ring,
		OpenObjectStore: func(context.Context) (storage.Client, error) { return in.store, nil },
	}))
	require.NoError(in.t, repository.NewNotificationConfigurationRepository(in.db).SealURLs(in.t.Context(), in.ring))
}

// requireReadable asserts that the product's own readers open a row to the fixture with the held keys.
func (in *installation) requireReadable(name, id string) {
	in.t.Helper()
	models.SetPlanOutputSealer(in.ring)
	in.t.Cleanup(func() { models.SetPlanOutputSealer(nil) })
	want := legacy.Values(in.t)[name].Plaintext
	if name == ansibleConfigColumn {
		var config models.AnsibleConfig
		require.NoError(in.t, in.db.Take(&config, "id = ?", id).Error)
		require.Equal(in.t, want, string(config.ConfigContent))
		return
	}
	config, err := repository.NewNotificationConfigurationRepository(in.db).GetByID(id)
	require.NoError(in.t, err)
	opened, err := models.OpenNotificationURL(in.ring, config.URL)
	require.NoError(in.t, err)
	require.Equal(in.t, want, opened)
}

func (in *installation) requireSealedUnder(key []byte, name, id string) {
	in.t.Helper()
	require.True(in.t, strings.HasPrefix(in.raw(name, id), in.entry(name).Prefix+crypto.EnvelopePrefix+crypto.KeyID(key)+":"), "%s %s", name, id)
	in.requireReadable(name, id)
}

func (in *installation) counts() ColumnCounts {
	in.t.Helper()
	counts, err := CountColumns(in.t.Context(), in.db, in.ring)
	require.NoError(in.t, err)
	return counts
}

func TestPrefixedColumnsFromAnUpgradeToARetiredKey(t *testing.T) {
	withoutRecountDelay(t)
	in, plain, sealed := releasedInstallation(t)
	counts := in.counts()
	require.EqualValues(t, 2, counts.Unsealed)
	require.EqualValues(t, 2, counts.Legacy)
	status, err := Status(t.Context(), in.db, in.ring, StatusOptions{})
	require.NoError(t, err)
	require.Contains(t, status, "Values stored without encryption in columns: 2.")

	// The upgrade seals the plaintext rows and leaves the rows of the earlier release as they are.
	in.start()
	for name := range plain {
		in.requireSealedUnder(releasedKey, name, plain[name])
		require.Equal(t, legacy.Values(t)[name].Ciphertext, in.raw(name, sealed[name]))
		in.requireReadable(name, sealed[name])
	}
	counts = in.counts()
	require.Zero(t, counts.Unsealed)
	require.EqualValues(t, 2, counts.Legacy)

	in.ring = keyring(t, newKey, releasedKey)
	in.promote(20 * time.Minute)
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, in.ring))
	in.holder(newKey, time.Hour, releasedKey)
	_, err = repository.EndSigningWindow(in.db)
	require.NoError(t, err)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	for name := range plain {
		in.requireSealedUnder(newKey, name, plain[name])
		in.requireSealedUnder(newKey, name, sealed[name])
	}

	// A row in the old format that appears after the pass keeps its key from being retired. A plaintext
	// row needs no key, so it is reported and the next pass seals it.
	released := crypto.KeyID(releasedKey)
	for _, name := range slices.Sorted(maps.Keys(plain)) {
		late := in.insert(in.entry(name), legacy.Values(t)[name].Ciphertext)
		err := in.rotation().Retire(t.Context(), released)
		require.ErrorIs(t, err, ErrRetireRefused, name)
		require.ErrorContains(t, err, "1 legacy values name no key", name)
		open := in.insert(in.entry(name), legacy.Values(t)[name].Plaintext)
		require.EqualValues(t, 1, in.counts().Unsealed)
		in.out.Reset()
		require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), in.out)
		require.Contains(t, in.out.String(), "Sealed 1 values that were stored without encryption.")
		require.NotContains(t, in.out.String(), legacy.Values(t)[name].Plaintext)
		in.requireSealedUnder(newKey, name, late)
		in.requireSealedUnder(newKey, name, open)
	}
	require.NoError(t, in.rotation().Retire(t.Context(), released))

	// The next start has the new key alone, and everything still opens.
	in.ring = keyring(t, newKey)
	in.start()
	counts = in.counts()
	require.Zero(t, counts.Unsealed+counts.Legacy+counts.Malformed+counts.ByKey[released])
	for name := range plain {
		in.requireSealedUnder(newKey, name, plain[name])
		in.requireSealedUnder(newKey, name, sealed[name])
	}
}

func TestReencryptKeepsAPlaintextRowThatChangedMeanwhile(t *testing.T) {
	in, plain, _ := releasedInstallation(t)
	require.NoError(t, schema.CreateEncryptionTables(in.db))
	in.promoteFirst(releasedKey)
	id := plain[notificationURLColumn]
	const edited = "https://hooks.example.test/edited"
	rotation := in.rotation()
	rotation.afterRead = func(location string) {
		if location == notificationURLColumn+" "+id {
			require.NoError(t, in.db.Exec("UPDATE notification_configurations SET url = ? WHERE id = ?", edited, id).Error)
		}
	}
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	require.Equal(t, edited, in.raw(notificationURLColumn, id))
	require.EqualValues(t, 1, in.lastPass().ColumnsSkipped)
	require.EqualValues(t, 1, in.counts().Unsealed, "the row that is left is still reported")
	in.requireSealedUnder(releasedKey, ansibleConfigColumn, plain[ansibleConfigColumn])
}

// promoteFirst records the only key of an installation.
func (in *installation) promoteFirst(key []byte) {
	in.t.Helper()
	require.NoError(in.t, repository.RegisterEncryptionKeys(in.db, nil, in.ring))
	active, err := repository.ActiveEncryptionKey(in.db)
	require.NoError(in.t, err)
	require.Equal(in.t, crypto.KeyID(key), active.KeyID)
}

// Giving up the released key empties the rows it sealed. The plaintext rows and the rows under the
// held key stay, and an emptied destination sends nothing anywhere.
func TestForgetEmptiesPrefixedColumnsAndKeepsPlaintext(t *testing.T) {
	in, plain, sealed := releasedInstallation(t)
	in.ring = keyring(t, newKey)
	kept := map[string]string{}
	for name := range plain {
		envelope, err := in.ring.Encrypt(legacy.Values(t)[name].Plaintext)
		require.NoError(t, err)
		kept[name] = in.insert(in.entry(name), in.entry(name).Prefix+envelope)
	}
	confirmation := in.dryRun()
	require.Contains(t, in.out.String(), ansibleConfigColumn+": 1 will be emptied")
	require.Contains(t, in.out.String(), notificationURLColumn+": 1 will be emptied")
	require.NoError(t, in.rotation().Forget(t.Context(), confirmation), in.out)
	for name := range plain {
		require.Empty(t, in.raw(name, sealed[name]))
		require.Equal(t, legacy.Values(t)[name].Plaintext, in.raw(name, plain[name]))
		in.requireSealedUnder(newKey, name, kept[name])
	}
	in.start()
	for name := range plain {
		in.requireSealedUnder(newKey, name, plain[name])
		require.Empty(t, in.raw(name, sealed[name]))
	}

	var config models.AnsibleConfig
	require.NoError(t, in.db.Take(&config, "id = ?", sealed[ansibleConfigColumn]).Error)
	require.Empty(t, config.ConfigContent)
	_, err := ansible.SplitStoredCfg(string(config.ConfigContent))
	require.NoError(t, err)
	repo := repository.NewNotificationConfigurationRepository(in.db)
	destination, err := repo.GetByID(sealed[notificationURLColumn])
	require.NoError(t, err)
	for _, kind := range []models.NotificationDestinationType{
		models.NotificationDestinationGeneric, models.NotificationDestinationSlack, models.NotificationDestinationMicrosoftTeams,
	} {
		destination.Destination = kind
		require.Error(t, notification.NewService(repo, in.ring, "").Verify(t.Context(), destination, notification.RunContext{}), kind)
	}
}

// A person can store a value that itself begins with a column's prefix. The current writers seal it like
// any other. One stored in plaintext before its column was sealed cannot be told from damaged ciphertext:
// the pass names it, leaves its bytes alone and converts everything else.
func TestReencryptValuesThatBeginWithThePrefix(t *testing.T) {
	in, plain, sealed := releasedInstallation(t)
	written, bare := map[string]string{}, map[string]string{}
	for name := range plain {
		prefix := in.entry(name).Prefix
		envelope, err := in.ring.Encrypt(prefix + "typed by a person")
		require.NoError(t, err)
		written[name] = in.insert(in.entry(name), prefix+envelope)
		bare[name] = in.insert(in.entry(name), prefix+"typed by a person")
	}
	require.NoError(t, schema.CreateEncryptionTables(in.db))
	in.promoteFirst(releasedKey)
	in.ring = keyring(t, newKey, releasedKey)
	in.promote(time.Hour)
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, in.ring))

	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	require.EqualValues(t, 2, in.lastPass().Failures)
	for name := range plain {
		prefix := in.entry(name).Prefix
		require.Contains(t, in.out.String(), "Failed: "+name+" "+bare[name]+": no held key opens it")
		require.Equal(t, prefix+"typed by a person", in.raw(name, bare[name]))
		in.requireSealedUnder(newKey, name, plain[name])
		in.requireSealedUnder(newKey, name, sealed[name])
		opened, err := keyring(t, newKey).Decrypt(strings.TrimPrefix(in.raw(name, written[name]), prefix))
		require.NoError(t, err)
		require.Equal(t, prefix+"typed by a person", opened)
	}
	require.NotContains(t, in.out.String(), "typed by a person")
}

// withUnreadableRows adds, in every prefixed column, a value that begins with the prefix and holds no
// ciphertext, and a prefix with nothing after it.
func withUnreadableRows(t *testing.T) (in *installation, plain, sealed map[string]string, unreadable map[string][]string) {
	t.Helper()
	in, plain, sealed = releasedInstallation(t)
	unreadable = map[string][]string{}
	for name := range plain {
		for _, content := range []string{"typed by a person", ""} {
			unreadable[name] = append(unreadable[name], in.insert(in.entry(name), in.entry(name).Prefix+content))
		}
	}
	return in, plain, sealed, unreadable
}

// giveUp empties the unreadable rows with keys forget and nothing else.
func (in *installation) giveUp(unreadable map[string][]string) {
	in.t.Helper()
	confirmation := in.dryRun()
	for name, ids := range unreadable {
		require.Contains(in.t, in.out.String(), name+": 2 will be emptied")
		for _, id := range ids {
			require.Contains(in.t, in.out.String(), name+" "+id)
		}
	}
	require.NoError(in.t, in.rotation().Forget(in.t.Context(), confirmation), in.out)
	for name, ids := range unreadable {
		for _, id := range ids {
			require.Empty(in.t, in.raw(name, id))
		}
	}
}

// Without another value that proves the key the start refuses, and keys forget is the way out.
func TestForgetLetsAnInstallationWithUnreadableValuesStart(t *testing.T) {
	in, plain, sealed, unreadable := withUnreadableRows(t)
	err := schema.Migrate(t.Context(), in.db, schema.Options{StateCrypto: in.ring})
	require.ErrorIs(t, err, repository.ErrEncryptionKeyRefused)
	in.giveUp(unreadable)
	in.start()
	for name := range plain {
		in.requireSealedUnder(releasedKey, name, plain[name])
		in.requireReadable(name, sealed[name])
	}
}

// Once another value proves the key the installation starts. Every command names what stays closed
// until keys forget clears it, and only then can the earlier key be retired.
func TestUnreadableValuesStayVisibleAfterTheStart(t *testing.T) {
	withoutRecountDelay(t)
	in, plain, sealed, unreadable := withUnreadableRows(t)
	const strict = "ansible_credentials.password"
	in.insert(in.entry(strict), legacy.Values(t)[strict].Ciphertext)
	in.start()

	status, err := Status(t.Context(), in.db, in.ring, StatusOptions{})
	require.NoError(t, err)
	require.Contains(t, status, "Values that no held key opens, so the current key does not protect them: 4\n")
	require.Contains(t, status, "Damaged envelopes in columns: 2\n")
	require.NotContains(t, status, "typed by a person")
	for name, ids := range unreadable {
		for _, id := range ids {
			require.Contains(t, status, "Unprotected value: "+name+" "+id+" (organization unknown)\n")
		}
		require.NotContains(t, status, sealed[name])
	}

	in.ring = keyring(t, newKey, releasedKey)
	in.promote(20 * time.Minute)
	require.NoError(t, repository.UseRecordedEncryptionKey(in.db, in.ring))
	in.holder(newKey, time.Hour, releasedKey)
	_, err = repository.EndSigningWindow(in.db)
	require.NoError(t, err)
	in.out.Reset()
	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	for name, ids := range unreadable {
		require.Contains(t, in.out.String(), "Failed: "+name+" "+ids[0]+": no held key opens it")
		require.Contains(t, in.out.String(), "Failed: "+name+" "+ids[1]+": it has the marker of a sealed value and nothing after it")
		require.Equal(t, in.entry(name).Prefix, in.raw(name, ids[1]))
	}
	require.ErrorIs(t, in.rotation().Retire(t.Context(), crypto.KeyID(releasedKey)), ErrRetireRefused)

	in.giveUp(unreadable)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	require.NoError(t, in.rotation().Retire(t.Context(), crypto.KeyID(releasedKey)))
	in.ring = keyring(t, newKey)
	in.start()
	for name := range plain {
		in.requireSealedUnder(newKey, name, plain[name])
		in.requireSealedUnder(newKey, name, sealed[name])
	}
	status, err = Status(t.Context(), in.db, in.ring, StatusOptions{})
	require.NoError(t, err)
	require.NotContains(t, status, "Unprotected value")
}

func TestSealingLeftoverRowsStopsForAPromotedKey(t *testing.T) {
	in, _, _ := releasedInstallation(t)
	require.NoError(t, schema.CreateEncryptionTables(in.db))
	in.promoteFirst(releasedKey)
	in.ring = keyring(t, releasedKey, newKey)
	record, err := repository.ReadEncryptionKeys(in.db)
	require.NoError(t, err)
	require.NoError(t, repository.RegisterEncryptionKeys(in.db, record, in.ring))
	for range columnPage + 10 {
		in.insert(in.entry(notificationURLColumn), "https://hooks.example.test/left")
	}
	rotation, promoted := in.rotation(), false
	rotation.afterRead = func(location string) {
		if !promoted && strings.HasPrefix(location, notificationURLColumn) {
			promoted = true
			in.activate(newKey, 0)
		}
	}
	require.ErrorIs(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}), ErrSuperseded)
	require.True(t, promoted)
	require.Positive(t, in.counts().Unsealed, "the pass went on under the superseded key")
}

// A plan output whose marker holds no ciphertext is named and cleared like the values of the other
// columns. One whose marker is not text is a plaintext plan to its reader: the start seals it, and the
// commands leave one that is still there alone.
func TestPlanOutputsWithoutCiphertext(t *testing.T) {
	const column, strict = "runs.plan_output", "ansible_credentials.password"
	in, _, _ := releasedInstallation(t)
	in.insert(in.entry(strict), legacy.Values(t)[strict].Ciphertext)
	marker := `{"` + models.PlanOutputSealedKey + `": `
	empty := in.insert(in.entry(column), marker+`""}`)
	typed := in.insert(in.entry(column), marker+`"typed by a person"}`)
	plain := in.insert(in.entry(column), marker+`{"a": 1}}`)
	in.start()
	sealed, err := repository.NewRunRepository(in.db).SealPlanOutputs(t.Context(), 10) // as the API's start does
	require.NoError(t, err)
	require.Positive(t, sealed)
	require.Contains(t, in.raw(column, plain), `"`+models.PlanOutputSealedKey+`": "sw1:`)
	open := in.insert(in.entry(column), marker+`{"a": 1}}`)

	require.EqualValues(t, 1, in.counts().Malformed)
	status, err := Status(t.Context(), in.db, in.ring, StatusOptions{})
	require.NoError(t, err)
	require.NotContains(t, status, "Unprotected value: "+column)
	require.Contains(t, status, "Plan outputs are counted and not opened here. keys status --plan-outputs opens each of them")
	require.Contains(t, status, "Opened here: notification URLs and Ansible configurations. Other columns are counted by the key their values name")
	require.Contains(t, status, "keys forget without a confirmation changes nothing and names every value and stored object that no held key opens")
	status, err = Status(t.Context(), in.db, in.ring, StatusOptions{PlanOutputs: true})
	require.NoError(t, err)
	require.NotContains(t, status, "not opened here")
	require.Contains(t, status, "Opened here: notification URLs, Ansible configurations and plan outputs.")
	for _, id := range []string{empty, typed} {
		require.Contains(t, status, "Unprotected value: "+column+" "+id+" (")
	}
	require.NotContains(t, status, open)

	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	require.EqualValues(t, 2, in.lastPass().Failures)
	require.Contains(t, in.out.String(), "Failed: "+column+" "+empty+": it has the marker of a sealed value and nothing after it")
	require.Contains(t, in.out.String(), "Failed: "+column+" "+typed+": no held key opens it")

	confirmation := in.dryRun()
	require.Contains(t, in.out.String(), column+": 2 will be emptied")
	require.NoError(t, in.rotation().Forget(t.Context(), confirmation), in.out)
	require.Empty(t, in.raw(column, empty))
	require.Empty(t, in.raw(column, typed))
	require.JSONEq(t, marker+`{"a": 1}}`, in.raw(column, open))
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), in.out)
}
