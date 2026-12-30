// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package keyrotation

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

// Every registry entry holds a value under the old key and one in legacy form. Writers store new
// values beside the pass. Afterwards nothing is left under the old key and every value still opens
// to what it was.
func TestReencryptConvertsTheWholeRegistry(t *testing.T) {
	in := newInstallation(t, time.Hour)
	in.holder(newKey, time.Hour, oldKey)
	written := 0
	rotation := in.rotation()
	writer := keyring(t, newKey, oldKey)
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	rotation.afterRead = func(string) {
		if written++; written%5 != 0 {
			return
		}
		entry := columns[written%len(columns)]
		sealed, err := writer.Encrypt("written during the pass")
		require.NoError(t, err)
		in.addValue(entry, sealed, "written during the pass")
	}

	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	in.requireUnder(newKey)
	require.Positive(t, written)
	counts, err := CountColumns(t.Context(), in.db, in.ring)
	require.NoError(t, err)
	require.Zero(t, counts.Legacy)
	require.Equal(t, map[string]int64{crypto.KeyID(newKey): int64(len(in.values))}, counts.ByKey)
	run := in.lastPass()
	require.Equal(t, models.ReencryptComplete, run.Status)
	require.True(t, run.Settled)
	require.EqualValues(t, len(in.objects), run.ObjectsRewritten)

	// A second pass finds nothing to do, and leaves every ciphertext as it is.
	before := in.storedValues()
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.Equal(t, before, in.storedValues())
	require.Zero(t, in.lastPass().ColumnsRewritten+in.lastPass().ObjectsRewritten)
	for _, secret := range in.values {
		require.NotContains(t, in.out.String(), secret)
	}
}

func configurationArchive(t *testing.T) []byte {
	t.Helper()
	var archive bytes.Buffer
	zipped, err := gzip.NewWriterLevel(&archive, gzip.NoCompression)
	require.NoError(t, err)
	payload := bytes.Repeat([]byte("# generated configuration\n"), 50000)
	files := tar.NewWriter(zipped)
	require.NoError(t, files.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o600, Size: int64(len(payload))}))
	_, err = files.Write(payload)
	require.NoError(t, err)
	require.NoError(t, files.Close())
	require.NoError(t, zipped.Close())
	return archive.Bytes()
}

// Pin re-encryption of a prepared archive that no preparation row references.
func TestReencryptPreparedArchiveAboveUploadLimit(t *testing.T) {
	in := newInstallation(t, time.Hour)
	ctx := t.Context()
	key := models.ConfigurationCaptureKey("cv-prepared", "prepared")
	archive := configurationArchive(t)

	t.Setenv("STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE", "2Mi")
	oldWriter := storage.NewSealed(in.store, keyring(t, oldKey), storage.ArtifactSealRules()...)
	require.EqualValues(t, 2<<20, storage.SealedLimit(oldWriter, key))
	require.NoError(t, oldWriter.PutStream(ctx, key, bytes.NewReader(archive), int64(len(archive))))
	t.Setenv("STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE", "1Mi")
	newWriter := storage.NewSealed(in.store, keyring(t, newKey), storage.ArtifactSealRules()...)
	var tooLarge *storage.SealedSizeError
	require.ErrorAs(t, newWriter.Put(ctx, key, archive), &tooLarge)
	require.EqualValues(t, 1<<20, tooLarge.Max)

	require.NoError(t, in.rotation().Reencrypt(ctx, ReencryptOptions{}), in.out)
	opened, err := newWriter.Get(ctx, key)
	require.NoError(t, err)
	require.True(t, bytes.Equal(archive, opened), "the opened archive changed")
}

func TestRotateConfigurationArchiveAfterLoweringUploadLimit(t *testing.T) {
	in := newInstallation(t, time.Hour)
	ctx := t.Context()
	key := models.ConfigurationTarballKey("cv-uploaded")
	archive := configurationArchive(t)
	t.Setenv("STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE", "2Mi")
	t.Setenv("STACKWEAVER_MAX_CONFIG_UPLOAD_MB", "2")
	require.LessOrEqual(t, len(archive), settings.ConfigurationUploadBytes(os.Getenv))
	oldWriter := storage.NewSealed(in.store, keyring(t, oldKey), storage.ArtifactSealRules()...)
	require.NoError(t, oldWriter.PutStream(ctx, key, bytes.NewReader(archive), int64(len(archive))))

	t.Setenv("STACKWEAVER_MAX_CONFIG_UPLOAD_MB", "1")
	require.Greater(t, len(archive), settings.ConfigurationUploadBytes(os.Getenv))
	t.Run("forget", func(t *testing.T) {
		require.NoError(t, in.rotation().Forget(t.Context(), ""))
		require.Contains(t, in.out.String(), "There is nothing to forget.")
	})
	t.Run("reencrypt", func(t *testing.T) {
		in.out.Reset()
		err := in.rotation().Reencrypt(t.Context(), ReencryptOptions{})
		require.NoError(t, err, in.out.String())
		newReader := storage.NewSealed(in.store, keyring(t, newKey), storage.ArtifactSealRules()...)
		opened, err := newReader.Get(t.Context(), key)
		require.NoError(t, err)
		require.True(t, bytes.Equal(archive, opened), "the opened archive changed")
	})
}

func TestReencryptContinuesAfterACancelledPass(t *testing.T) {
	in := newInstallation(t, time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	rotation, rows := in.rotation(), 0
	rotation.afterRead = func(string) {
		if rows++; rows == 5 {
			cancel()
		}
	}
	require.ErrorIs(t, rotation.Reencrypt(ctx, ReencryptOptions{}), context.Canceled)
	stopped := in.lastPass()
	require.Equal(t, models.ReencryptStopped, stopped.Status)
	require.NotNil(t, stopped.FinishedAt)
	require.EqualValues(t, 4, stopped.ColumnsRewritten)

	rotation = in.rotation()
	objects := 0
	ctx, cancel = context.WithCancel(t.Context())
	rotation.beforeObjectWrite = func(string) {
		if objects++; objects == 3 {
			cancel()
		}
	}
	require.ErrorIs(t, rotation.Reencrypt(ctx, ReencryptOptions{}), context.Canceled)

	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	in.requireUnder(newKey)
}

func TestReencryptKeepsWhatChangedMeanwhile(t *testing.T) {
	in := newInstallation(t, time.Hour)
	rotation := in.rotation()
	var changed string
	rotation.afterRead = func(location string) {
		if changed != "" || !strings.HasPrefix(location, "variables.value ") {
			return
		}
		changed = location
		sealed, err := keyring(t, newKey).Encrypt("the user's new value")
		require.NoError(t, err)
		require.NoError(t, in.db.Exec("UPDATE variables SET value = ? WHERE id = ?", sealed, strings.Fields(location)[1]).Error)
		in.values[location] = "the user's new value"
	}
	replaced, deleted := "", ""
	rotation.beforeObjectWrite = func(key string) {
		switch {
		case replaced == "" && strings.HasPrefix(key, "configuration-versions/"):
			replaced = key
			sealed, err := keyring(t, newKey).EncryptAtRest([]byte("the newer archive"))
			require.NoError(t, err)
			require.NoError(t, in.store.Put(t.Context(), key, sealed))
			in.objects[key] = "the newer archive"
		case deleted == "" && strings.HasPrefix(key, "configuration-versions/") && key != replaced:
			deleted = key
			require.NoError(t, in.store.Delete(t.Context(), key))
			delete(in.objects, key)
		}
	}
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}))
	require.NotEmpty(t, changed)
	require.NotEmpty(t, deleted)
	in.requireUnder(newKey)
	_, err := in.store.Get(t.Context(), deleted)
	require.ErrorIs(t, err, storage.ErrNotFound)
	run := in.lastPass()
	require.EqualValues(t, 1, run.ColumnsSkipped)
	require.EqualValues(t, 2, run.ObjectsSkipped)
}

func TestReencryptIsSupersededByAPromotion(t *testing.T) {
	for _, during := range []string{"columns", "objects"} {
		t.Run(during, func(t *testing.T) {
			in := newInstallation(t, time.Hour)
			in.ring = keyring(t, newKey, oldKey, foreignKey)
			in.promote(time.Hour)
			require.NoError(t, in.ring.SetSealingKey(crypto.KeyID(newKey)))
			rotation, promoted := in.rotation(), false
			promote := func(string) {
				if !promoted {
					promoted = true
					in.activate(foreignKey, 0)
				}
			}
			if during == "columns" {
				rotation.afterRead = promote
			} else {
				rotation.beforeObjectWrite = promote
			}
			require.ErrorIs(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}), ErrSuperseded)
			run := in.lastPass()
			require.Equal(t, models.ReencryptSuperseded, run.Status)
			require.Equal(t, crypto.KeyID(newKey), run.TargetKeyID)
		})
	}
}

func TestReencryptNeedsAStoppedInstallationWithoutConditionalOverwrite(t *testing.T) {
	in := newInstallation(t, time.Hour)
	holder := in.holder(newKey, time.Hour, oldKey)
	rotation := in.rotation()
	rotation.Store = unconditional{in.store}
	before := objectBytes(t, in)
	err := rotation.Reencrypt(t.Context(), ReencryptOptions{})
	require.ErrorIs(t, err, ErrStopRequired)
	require.ErrorContains(t, err, holder.InstanceID.String())
	require.Equal(t, before, objectBytes(t, in))
	require.Equal(t, models.ReencryptStopped, in.lastPass().Status)

	// A process that starts during the pass waits for its first heartbeat until the pass is over.
	require.NoError(t, in.db.Exec("UPDATE encryption_key_holders SET seen_at = clock_timestamp() - interval '61 seconds'").Error)
	blocked := false
	rotation.beforeObjectWrite = func(string) {
		if blocked {
			return
		}
		blocked = true
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		require.Error(t, in.db.WithContext(ctx).Exec("SELECT 1 FROM encryption_keys WHERE active FOR UPDATE").Error)
	}
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}))
	require.True(t, blocked)
	in.requireUnder(newKey)
}

// The command holds the keys lock on one connection and the stopped pass the migration lock on another,
// so a pool of two connections is all the pass may use.
func TestStoppedObjectPassNeedsOnlyTwoConnections(t *testing.T) {
	in := newInstallation(t, time.Hour)
	sqlDB, err := in.db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(2)
	rotation := in.rotation()
	rotation.Store = unconditional{in.store}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	require.NoError(t, rotation.Reencrypt(ctx, ReencryptOptions{}))
	in.requireUnder(newKey)
}

func objectBytes(t *testing.T, in *installation) map[string]string {
	t.Helper()
	stored := map[string]string{}
	for key := range in.objects {
		data, err := in.store.Get(t.Context(), key)
		require.NoError(t, err)
		stored[key] = string(data)
	}
	return stored
}

func TestReencryptNamesWhatItCannotOpen(t *testing.T) {
	in := newInstallation(t, time.Hour)
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	foreign, err := keyring(t, foreignKey).Encrypt("a lost secret")
	require.NoError(t, err)
	location := in.addValue(columns[0], foreign, "")
	delete(in.values, location)
	object := in.addObject("fixed saved plans", []byte(foreign), "")
	delete(in.objects, object)
	broken := in.addObject("published state", []byte(legacyCiphertext(t, oldKey, "another state")), "the state its row records")
	delete(in.objects, broken)
	in.addObjectUnsealed(t)

	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	run := in.lastPass()
	require.Equal(t, models.ReencryptFailed, run.Status)
	require.EqualValues(t, 3, run.Failures)
	for _, name := range []string{location, object, broken} {
		require.Contains(t, in.out.String(), "Failed: "+name)
	}
	require.NotContains(t, in.out.String(), foreign)
	stored, err := in.store.Get(t.Context(), object)
	require.NoError(t, err)
	require.Equal(t, foreign, string(stored))
	// The rest is done.
	remaining := in.storedValues()
	delete(remaining, location)
	for location := range remaining {
		require.True(t, in.ring.UnderSealingKey(remaining[location]), location)
	}
}

// The upload limit can be lowered after an archive was stored. The archive still belongs to the
// installation: it is re-encrypted, and it is not lost.
func TestReencryptAnArchiveAboveALoweredUploadLimit(t *testing.T) {
	in := newInstallation(t, time.Hour)
	archive := strings.Repeat("a", 2<<20)
	object := in.addObject("configuration archives", []byte(legacyCiphertext(t, oldKey, archive)), archive)
	t.Setenv("STACKWEAVER_MAX_CONFIG_UPLOAD_MB", "1")

	opens, err := schema.SealedObjectOpens(t.Context(), in.store, in.ring, "configuration archives", object)
	require.NoError(t, err)
	require.True(t, opens)
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	in.requireUnder(newKey)
}

// A sealed object the registry does not know must not be passed over: nobody could open it any more
// once its key is retired.
// The log cap keeps a tail and a bare byte count beside a log. A decimal count is valid base64, so an
// unclassified one would be taken for a sealed object that no key opens.
func TestReencryptLeavesTheLogCapObjectsAlone(t *testing.T) {
	in := newInstallation(t, time.Hour)
	for key, body := range map[string]string{
		"runs/run-capped/logs/plan.log":         "output",
		"runs/run-capped/logs/plan.log.tail":    "lastline",
		"runs/run-capped/logs/plan.log.dropped": "4096",
	} {
		require.NoError(t, in.store.Put(t.Context(), key, []byte(body)))
	}
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.Equal(t, models.ReencryptComplete, in.lastPass().Status)
	body, err := in.store.Get(t.Context(), "runs/run-capped/logs/plan.log.dropped")
	require.NoError(t, err)
	require.Equal(t, "4096", string(body))
}

func TestReencryptNamesAnObjectOfAnUnknownKind(t *testing.T) {
	in := newInstallation(t, time.Hour)
	put := func(key, content string) {
		t.Helper()
		require.NoError(t, in.store.Put(t.Context(), key, []byte(content)))
	}
	envelope, err := keyring(t, oldKey).Encrypt("a new kind of report")
	require.NoError(t, err)
	put("runs/run-1/report.bin", envelope)
	put("workspaces/ws-1/drift.json", legacyCiphertext(t, oldKey, strings.Repeat("an old kind of report", 400)))
	// Neither a log that reads like base64 nor a file that cannot be ciphertext stops the pass.
	put(models.RunLogKey("run-1", "plan"), "Done")
	put("runs/run-1/notes.txt", "Notes, in plain text.")
	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	require.Contains(t, in.out.String(), "Failed: runs/run-1/report.bin: ")
	require.Contains(t, in.out.String(), "Failed: workspaces/ws-1/drift.json: ")
	require.EqualValues(t, 2, in.lastPass().Failures)
	in.requireUnder(newKey)
	stored, err := in.store.Get(t.Context(), "runs/run-1/report.bin")
	require.NoError(t, err)
	require.Equal(t, envelope, string(stored))
}

// addObjectUnsealed stores a binary from before encryption at rest, which no pass touches.
func (in *installation) addObjectUnsealed(t *testing.T) {
	t.Helper()
	key := models.ConfigurationTarballKey("cv-unsealed")
	require.NoError(t, in.store.Put(t.Context(), key, []byte("\x1f\x8b\x08 an old archive")))
	t.Cleanup(func() {
		got, err := in.store.Get(context.Background(), key)
		require.NoError(t, err)
		require.Equal(t, "\x1f\x8b\x08 an old archive", string(got))
	})
}

// A store that acknowledges a write and returns something else must not cost an object.
func TestReencryptPutsAnObjectBackThatDoesNotReadBack(t *testing.T) {
	in := newInstallation(t, time.Hour)
	before := objectBytes(t, in)
	rotation := in.rotation()
	rotation.Store = &corrupting{Memory: in.store}
	err := rotation.Reencrypt(t.Context(), ReencryptOptions{})
	require.ErrorContains(t, err, "The earlier bytes are back in place")
	require.Equal(t, before, objectBytes(t, in))
	require.Equal(t, models.ReencryptStopped, in.lastPass().Status)
}

// A promotion between the bad read and the repair supersedes the pass, but the damaged bytes still
// go back: the repair never waits on the pass's own key.
func TestReencryptRepairsAnObjectWhenAKeyIsPromotedMeanwhile(t *testing.T) {
	in := newInstallation(t, time.Hour)
	in.ring = keyring(t, newKey, oldKey, foreignKey)
	in.promote(time.Hour)
	require.NoError(t, in.ring.SetSealingKey(crypto.KeyID(newKey)))
	before := objectBytes(t, in)
	rotation := in.rotation()
	store := &corrupting{Memory: in.store}
	store.afterDamage = func() { in.activate(foreignKey, 0) }
	rotation.Store = store
	err := rotation.Reencrypt(t.Context(), ReencryptOptions{})
	require.Error(t, err)
	require.Equal(t, before, objectBytes(t, in))
}

// Somebody can store a newer object between the bad read and the repair. It must stay.
func TestReencryptRepairKeepsANewerObject(t *testing.T) {
	in := newInstallation(t, time.Hour)
	rotation := in.rotation()
	store := &corrupting{Memory: in.store}
	newer, err := keyring(t, newKey).EncryptAtRest([]byte("a newer object"))
	require.NoError(t, err)
	var key string
	store.beforeRepair = func(damaged string) {
		key = damaged
		in.objects[key] = "a newer object"
		require.NoError(t, in.store.Put(t.Context(), key, newer))
	}
	rotation.Store = store
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}))
	require.NotEmpty(t, key)
	in.requireUnder(newKey)
}

// corrupting damages the first object it is given and stores every later one as it is.
type corrupting struct {
	*storagetest.Memory
	damaged      string
	beforeRepair func(key string)
	afterDamage  func()
}

func (s *corrupting) PutStreamIfMatch(ctx context.Context, key string, body io.ReadSeeker, size int64, etag string) error {
	if s.damaged == "" {
		s.damaged = key
		err := s.PutIfMatch(ctx, key, []byte("sw1:damaged"), etag)
		if s.afterDamage != nil {
			s.afterDamage()
		}
		return err
	}
	if key == s.damaged && s.beforeRepair != nil {
		s.beforeRepair(key)
		s.beforeRepair = nil
	}
	return s.Memory.PutStreamIfMatch(ctx, key, body, size, etag)
}

// The temporary files hold ciphertext, are readable for their owner only, and are gone after every
// way out. What a killed pass left behind goes with the next one.
func TestReencryptTemporaryFiles(t *testing.T) {
	folder := t.TempDir()
	t.Setenv("TMPDIR", folder)
	entries := func() []os.DirEntry {
		t.Helper()
		found, err := os.ReadDir(folder)
		require.NoError(t, err)
		return found
	}
	in := newInstallation(t, time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	rotation, seen := in.rotation(), ""
	rotation.beforeObjectWrite = func(key string) {
		if seen != "" {
			return
		}
		require.Len(t, entries(), 1)
		seen = filepath.Join(folder, entries()[0].Name())
		info, err := os.Stat(seen)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		for _, name := range []string{"earlier", "sealed"} {
			info, err := os.Stat(filepath.Join(seen, name))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			data, err := os.ReadFile(filepath.Join(seen, name)) //nolint:gosec // G304: the pass's own file
			require.NoError(t, err)
			require.NotEmpty(t, data)
			require.NotContains(t, string(data), in.objects[key])
		}
		cancel()
	}
	require.ErrorIs(t, rotation.Reencrypt(ctx, ReencryptOptions{}), context.Canceled)
	require.NotEmpty(t, seen)
	require.Empty(t, entries())

	require.NoError(t, os.Mkdir(seen, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(seen, "earlier"), []byte("left by a killed pass"), 0o600))
	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}))
	require.Empty(t, entries())
	in.requireUnder(newKey)
}

func TestReencryptVCSTokensFromBeforeEncryption(t *testing.T) {
	in := newInstallation(t, time.Hour)
	columns, err := presentColumns(t.Context(), in.db)
	require.NoError(t, err)
	var location string
	for _, entry := range columns {
		if entry.Table == "vcs_connections" && entry.Column == "access_token" {
			location = in.addValue(entry, "ghp_from-before", "ghp_from-before")
		}
	}
	require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrPassIncomplete)
	require.Contains(t, in.out.String(), "Ambiguous VCS token: "+location)
	require.NotContains(t, in.out.String(), "ghp_from-before")
	require.Equal(t, "ghp_from-before", in.storedValues()[location])
	require.Equal(t, models.ReencryptFailed, in.lastPass().Status)

	require.NoError(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{VCSLegacyPlaintext: true}))
	in.requireUnder(newKey)
}

// The lock belongs to a database session. When that session is lost, a pass that is still running no
// longer keeps a second one out, and the second one removes the first one's temporary folder. Neither
// may cost a value or an object, and each pass must keep working on its own files.
func TestTwoPassesAfterTheLockIsLost(t *testing.T) {
	folder := t.TempDir()
	t.Setenv("TMPDIR", folder)
	in := newInstallation(t, time.Hour)
	first, second := in.rotation(), in.rotation()
	// Each pass reports to its own writer: they overlap.
	second.Out = &bytes.Buffer{}
	objects := 0
	first.beforeObjectWrite = func(string) {
		if objects++; objects != 3 {
			return
		}
		require.ErrorIs(t, second.Reencrypt(t.Context(), ReencryptOptions{}), ErrBusy)
		require.NoError(t, in.db.Exec(`SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
			WHERE l.locktype = 'advisory' AND l.granted AND d.datname = current_database()`).Error)
		require.NoError(t, second.Reencrypt(t.Context(), ReencryptOptions{}), second.Out)
	}
	require.NoError(t, first.Reencrypt(t.Context(), ReencryptOptions{}), in.out)
	require.GreaterOrEqual(t, objects, 3)
	in.requireUnder(newKey)
	left, err := os.ReadDir(folder)
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestOnlyOneKeysCommandRunsAtATime(t *testing.T) {
	in := newInstallation(t, time.Hour)
	rotation, tried := in.rotation(), false
	rotation.afterRead = func(string) {
		if !tried {
			tried = true
			require.ErrorIs(t, in.rotation().Retire(t.Context(), crypto.KeyID(oldKey)), ErrBusy)
			require.ErrorIs(t, in.rotation().Forget(t.Context(), ""), ErrBusy)
			require.ErrorIs(t, in.rotation().Reencrypt(t.Context(), ReencryptOptions{}), ErrBusy)
		}
	}
	require.NoError(t, rotation.Reencrypt(t.Context(), ReencryptOptions{}))
	require.True(t, tried)
}
