// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: the checksum a state version stores, not a security measure
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// objectPrefixes hold every sealed object. Listing them finds the objects a row names and also the
// staged and historical ones that no row does.
var objectPrefixes = []string{"workspaces/", "runs/", "configuration-versions/", "playbooks/"}

// ErrStopRequired reports an object pass that needs the installation stopped.
var ErrStopRequired = errors.New("this object store ignores the condition of an overwrite, so stored objects can only be re-encrypted while every API and orchestrator is stopped")

// overwrite stores a file over the object that was read with etag.
type overwrite func(ctx context.Context, key string, file *objectFile, etag string) error

func (p *pass) objects(ctx context.Context) error {
	if err := p.checkTarget(ctx); err != nil {
		return err
	}
	switch err := storage.ProbeConditionalPut(ctx, p.Store); {
	case err == nil:
		restore := func(ctx context.Context, key string, file *objectFile, etag string) error {
			return file.put(func(body io.ReadSeeker, size int64) error {
				return storage.PutStreamIfMatch(ctx, p.Store, key, body, size, etag)
			})
		}
		return p.objectPass(ctx, p.DB, func(ctx context.Context, key string, file *objectFile, etag string) error {
			if err := p.checkTarget(ctx); err != nil {
				return err
			}
			return restore(ctx, key, file, etag)
		}, restore)
	case errors.Is(err, storage.ErrConditionalPutUnsupported):
		return p.stoppedObjectPass(ctx)
	default:
		return fmt.Errorf("checking whether the object store supports conditional overwrites: %w", err)
	}
}

// stoppedObjectPass overwrites without a condition, so nothing else may write meanwhile. It holds
// the migration lock, which an API start waits for, and the active key's row, which every heartbeat
// needs, from the check that no process is live until the last object is written.
func (p *pass) stoppedObjectPass(ctx context.Context) error {
	return schema.WithMigrationLock(ctx, p.DB, func(conn *gorm.DB) error {
		return conn.Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec("SET LOCAL idle_in_transaction_session_timeout = 0").Error; err != nil {
				return fmt.Errorf("preparing the stopped object pass: %w", sanitized(ctx, err))
			}
			active, err := repository.LockActiveEncryptionKey(tx)
			if err != nil {
				return err
			}
			if active.Seq != p.run.TargetSeq {
				return ErrSuperseded
			}
			holders, err := repository.LiveEncryptionKeyHolders(tx)
			if err != nil {
				return err
			}
			if len(holders) > 0 {
				names := make([]string, len(holders))
				for i, holder := range holders {
					names[i] = holder.Component + " " + holder.InstanceID.String()
				}
				return fmt.Errorf("%w. Still live: %s. Stop them, wait one minute and run keys reencrypt again. The columns are done", ErrStopRequired, strings.Join(names, ", "))
			}
			p.printf("The object store ignores conditional overwrites. No process is live, so the objects are overwritten with the installation stopped. Keep it stopped until the pass ends.")
			write := func(ctx context.Context, key string, file *objectFile, _ string) error {
				// A lost session has released the locks, and a process may have started since.
				if err := tx.Exec("SELECT 1").Error; err != nil {
					return fmt.Errorf("holding the installation stopped: %w", sanitized(ctx, err))
				}
				return file.put(func(body io.ReadSeeker, size int64) error { return p.Store.PutStream(ctx, key, body, size) })
			}
			return p.objectPass(ctx, tx, write, write)
		})
	})
}

// objectPass writes with write and, when an object does not read back, puts the earlier bytes back
// with restore. A restore never asks whether the pass's key is still the active one: the damaged
// bytes must not stay because a promotion superseded the pass.
//
// db is the handle every query of the object pass uses. The stopped pass gives its transaction, so the
// command needs no connection beyond the two it already holds.
func (p *pass) objectPass(ctx context.Context, db *gorm.DB, write, restore overwrite) error {
	files, err := newObjectFiles(ctx, db)
	if err != nil {
		return err
	}
	defer files.remove()
	p.files, p.objectDB = files, db
	return visitObjects(ctx, p.Store, func(kind string, object storage.ObjectInfo) error {
		return p.reencryptObject(ctx, kind, object, write, restore)
	})
}

// unknownKind marks an object under a sealed prefix that no key rule of the registry names.
const unknownKind = ""

// visitObjects goes through every object that is or can be sealed. An object of a kind the registry
// does not know is visited as unknownKind when its content can be ciphertext, so it is never passed
// over in silence.
func visitObjects(ctx context.Context, store storage.Client, visit func(string, storage.ObjectInfo) error) error {
	for _, prefix := range objectPrefixes {
		err := store.ListPages(ctx, prefix, func(page []storage.ObjectInfo) error {
			for _, object := range page {
				if err := ctx.Err(); err != nil {
					return err
				}
				kind := schema.SealedObjectKind(object.Key)
				if kind == unknownKind {
					if schema.UnsealedObject(object.Key) {
						continue
					}
					suspect, err := canBeSealed(ctx, store, kind, object.Key)
					if err != nil {
						return fmt.Errorf("reading object %s: %w", object.Key, err)
					}
					if !suspect {
						continue
					}
				}
				if err := visit(kind, object); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("going through the objects under %s: %w", prefix, err)
		}
	}
	return nil
}

// countObjectKeys counts named keys from object headers. The empty key counts
// objects that look sealed and leave their key unknown.
func countObjectKeys(ctx context.Context, db *gorm.DB, store storage.Client) (map[string]int, error) {
	givenUp, err := givenUpValues(ctx, db)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int)
	err = visitObjects(ctx, store, func(kind string, object storage.ObjectInfo) error {
		id, err := objectKeyID(ctx, store, object.Key)
		if errors.Is(err, storage.ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading object %s: %w", object.Key, err)
		}
		if id == "" {
			sealed, err := canBeSealed(ctx, store, kind, object.Key)
			if err != nil {
				return fmt.Errorf("reading object %s: %w", object.Key, err)
			}
			if !sealed {
				return nil
			}
		}
		if forgotten, ok := givenUp[objectLocation(object.Key)]; ok {
			digest, err := objectDigest(ctx, store, object.Key)
			if errors.Is(err, storage.ErrNotFound) || err == nil && bytes.Equal(forgotten, digest) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("reading object %s: %w", object.Key, err)
			}
		}
		counts[id]++
		return nil
	})
	return counts, err
}

// objectAttempts is how often a pass reads an object again that changed under it.
const objectAttempts = 3

// reencryptObject seals one object again when it is not under the active key. An object that was
// replaced or deleted since it was read keeps its newer state.
func (p *pass) reencryptObject(ctx context.Context, kind string, object storage.ObjectInfo, write, restore overwrite) error {
	if kind == unknownKind {
		p.fail(object.Key, "it looks sealed and is of a kind this release does not know")
		return nil
	}
	id, err := objectKeyID(ctx, p.Store, object.Key)
	if errors.Is(err, storage.ErrNotFound) || err == nil && id == p.run.TargetKeyID {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading object %s: %w", object.Key, err)
	}
	// Use the kind's format limit. SealRule.MaxBytes governs new writes through
	// the sealed client, while this pass streams existing objects through the raw store.
	limit, _ := schema.SealedObjectLimit(kind)
	if object.Size > int64(crypto.SealedSize(limit)) {
		p.fail(object.Key, "it is larger than any object of its kind")
		return nil
	}
	for range objectAttempts {
		done, err := p.reencryptOnce(ctx, kind, object.Key, write, restore)
		if err != nil || done {
			return err
		}
		p.run.ObjectsSkipped++
	}
	p.fail(object.Key, "it kept changing while it was re-encrypted")
	return nil
}

// reencryptOnce reports false when the object changed between its read and its write. The object is
// copied to one file and sealed again into another, so its size does not matter to the memory of this
// process. Both files hold ciphertext only.
func (p *pass) reencryptOnce(ctx context.Context, kind, key string, write, restore overwrite) (bool, error) {
	etag, err := p.download(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading object %s: %w", key, err)
	}
	earlier, sealed := p.files.earlier, p.files.sealed
	head, err := earlier.head()
	if err != nil {
		return false, fmt.Errorf("reading object %s: %w", key, err)
	}
	if id, named := crypto.SealedKeyID(head); head == "" || named && id == p.run.TargetKeyID {
		return true, nil
	}
	content := contentSums{sha256: sha256.New(), md5: md5.New()} //nolint:gosec // G401: see the import
	if err := sealed.reset(); err != nil {
		return false, fmt.Errorf("sealing object %s: %w", key, err)
	}
	err = p.Ring.ResealAtRest(sealed, earlier, content.sha256, content.md5)
	switch {
	case errors.Is(err, crypto.ErrOpenFailed), errors.Is(err, crypto.ErrKeyNotHeld), errors.Is(err, crypto.ErrMalformedEnvelope):
		return true, p.unopened(ctx, kind, key, head)
	case err != nil:
		return false, fmt.Errorf("sealing object %s: %w", key, err)
	}
	matches, err := p.stateMatches(ctx, kind, key, content)
	if err != nil {
		return false, err
	}
	if !matches {
		p.fail(key, "its content does not match the checksum of its state version")
		return true, nil
	}
	if p.beforeObjectWrite != nil {
		p.beforeObjectWrite(key)
	}
	err = write(ctx, key, sealed, etag)
	if errors.Is(err, storage.ErrObjectChanged) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("writing object %s: %w", key, err)
	}
	return p.readBack(ctx, key, content.sha256.Sum(nil), restore)
}

// download copies the stored object to the earlier file and returns its ETag, which is empty for a
// store without usable ones. That store takes the stopped pass.
func (p *pass) download(ctx context.Context, key string) (string, error) {
	body, etag, err := p.openStored(ctx, key)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	if err := p.files.earlier.reset(); err != nil {
		return "", err
	}
	_, err = io.Copy(p.files.earlier, body)
	return etag, err
}

func (p *pass) openStored(ctx context.Context, key string) (io.ReadCloser, string, error) {
	body, etag, err := storage.GetStreamWithETag(ctx, p.Store, key)
	if errors.Is(err, storage.ErrConditionalPutUnsupported) {
		body, err = p.Store.GetStream(ctx, key)
		return body, "", err
	}
	return body, etag, err
}

// unopened counts an object that no held key opens, unless it was given up or was stored before
// encryption at rest. The latter needs no key.
func (p *pass) unopened(ctx context.Context, kind, key, head string) error {
	digest, err := p.files.earlier.digest()
	if err != nil {
		return fmt.Errorf("reading object %s: %w", key, err)
	}
	if given, ok := p.givenUp[objectLocation(key)]; ok && bytes.Equal(given, digest) {
		return nil
	}
	if !crypto.IsSealedEnvelope(head) {
		readable, err := schema.SealedObjectOpens(ctx, p.Store, p.Ring, kind, key)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("reading object %s: %w", key, err)
		}
		if err != nil || readable {
			return nil
		}
	}
	p.fail(key, openFailure(head))
	return nil
}

// readBack proves that what the store returns now opens to the same content under the active key. An
// object somebody replaced since the write is theirs. Anything else ends the pass at this object, and
// the earlier bytes go back over exactly what was read here, never over something newer.
func (p *pass) readBack(ctx context.Context, key string, digest []byte, restore overwrite) (bool, error) {
	body, etag, err := p.openStored(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		p.run.ObjectsRewritten++
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading object %s back: %w", key, err)
	}
	defer func() { _ = body.Close() }()
	content := sha256.New()
	keyID, err := p.Ring.HashAtRest(body, content)
	if errors.Is(err, crypto.ErrObjectUnread) {
		return false, fmt.Errorf("reading object %s back: %w", key, err)
	}
	if err == nil && keyID != p.run.TargetKeyID {
		return false, nil // a whole object under another key: not this pass's, so it is read again
	}
	if err == nil {
		// The seal verifies under the active key, so this is the pass's own object or a newer one.
		if !bytes.Equal(content.Sum(nil), digest) {
			p.run.ObjectsSkipped++
			return true, nil
		}
		p.run.ObjectsRewritten++
		return true, nil
	}
	err = restore(context.WithoutCancel(ctx), key, p.files.earlier, etag)
	switch {
	case errors.Is(err, storage.ErrObjectChanged):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("object %s did not read back as it was written, and putting the earlier bytes back failed: %w", key, err)
	}
	return false, fmt.Errorf("object %s did not read back as it was written. The earlier bytes are back in place", key)
}

// objectKeyID reads only the start of an object, so a pass that continues an earlier one does not
// download what is done. It is empty for an object that names no key.
func objectKeyID(ctx context.Context, store storage.Client, key string) (string, error) {
	body, err := store.GetStream(ctx, key)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	start := make([]byte, crypto.EnvelopeOverhead+1)
	n, err := io.ReadFull(body, start)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	id, _ := crypto.SealedKeyID(string(start[:n]))
	return id, nil
}

// canBeSealed reports whether an object starts like a sealed one, which is always base64 text or an
// envelope.
func canBeSealed(ctx context.Context, store storage.Client, kind, key string) (bool, error) {
	body, err := store.GetStream(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = body.Close() }()
	start, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil || len(start) == 0 {
		return false, err
	}
	if kind == "legacy state" && string(start) == "null" {
		return false, nil // a valid unsealed state document
	}
	if crypto.IsSealedEnvelope(string(start)) {
		return true, nil
	}
	return !bytes.ContainsFunc(start, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '+' && r != '/' && r != '='
	}), nil
}

func objectLocation(key string) string { return "object " + key }

// contentSums are the checksums of an object's plaintext.
type contentSums struct{ sha256, md5 hash.Hash }

// stateMatches checks a state object against the checksum its row records. An object no row names
// has nothing to be checked against.
func (p *pass) stateMatches(ctx context.Context, kind, key string, content contentSums) (bool, error) {
	parts := strings.Split(key, "/")
	db := p.objectDB.WithContext(ctx)
	switch kind {
	case "published state":
		id, err := uuid.Parse(strings.TrimSuffix(parts[len(parts)-1], ".json"))
		if err != nil {
			return false, nil
		}
		var digests [][]byte
		if err := db.Raw(`SELECT digest FROM state_publications WHERE id = ? AND workspace_id = ?
			UNION ALL SELECT object_digest FROM state_versions WHERE publication_id = ? AND workspace_id = ?`,
			id, parts[1], id, parts[1]).Scan(&digests).Error; err != nil {
			return false, fmt.Errorf("reading the checksum of %s: %w", key, sanitized(ctx, err))
		}
		sum := content.sha256.Sum(nil)
		for _, digest := range digests {
			if len(digest) > 0 && !bytes.Equal(digest, sum) {
				return false, nil
			}
		}
	case "legacy state":
		version, err := strconv.Atoi(strings.TrimSuffix(parts[len(parts)-1], ".json"))
		if err != nil {
			return true, nil
		}
		var checksums []string
		if err := db.Raw(`SELECT COALESCE(md5, '') FROM state_versions
			WHERE workspace_id = ? AND version = ? AND publication_id IS NULL`, parts[1], version).Scan(&checksums).Error; err != nil {
			return false, fmt.Errorf("reading the checksum of %s: %w", key, sanitized(ctx, err))
		}
		sum := hex.EncodeToString(content.md5.Sum(nil))
		for _, checksum := range checksums {
			if checksum != "" && checksum != sum {
				return false, nil
			}
		}
	}
	return true, nil
}
