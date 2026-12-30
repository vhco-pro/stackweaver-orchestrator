// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// ErrForgetRefused reports a confirmation that does not fit what is stored now.
var ErrForgetRefused = errors.New("nothing was changed")

// lostValue is one value that no held key opens.
type lostValue struct {
	location string
	table    string
	keyID    string // empty when the value names none
	digest   []byte
	delivery bool
	object   bool
}

type losses []lostValue

// confirmation is a digest of the exact list and of the lost keys of the record. It changes when a
// value, an object, the held keys or the keys that are given up do.
func (l losses) confirmation(keys []string) string {
	lines := make([]string, 0, len(l)+len(keys))
	for _, value := range l {
		lines = append(lines, fmt.Sprintf("%s\x00%s\x00%x", value.location, value.keyID, value.digest))
	}
	for _, id := range keys {
		lines = append(lines, "key\x00"+id)
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func (l losses) keyIDs() []string {
	ids := map[string]bool{}
	for _, value := range l {
		if value.keyID != "" {
			ids[value.keyID] = true
		}
	}
	return slices.Sorted(maps.Keys(ids))
}

// Forget gives up the values of a key nobody has any more. Without a confirmation it changes nothing
// and prints what would be lost, with the digest that confirms exactly that list.
func (r *Rotation) Forget(ctx context.Context, confirmation string) error {
	return r.exclusive(ctx, func() error {
		// Objects are only listed, so they are read before anything is locked.
		lostObjects, err := r.lostObjects(ctx)
		if err != nil {
			return err
		}
		if confirmation == "" {
			record, err := repository.ReadEncryptionKeys(r.DB.WithContext(ctx))
			if err != nil {
				return err
			}
			lost, unclear, err := r.lostColumns(ctx, r.DB)
			if err != nil {
				return err
			}
			r.printLosses(slices.Concat(lost, lostObjects), unclear, r.lostKeys(record))
			return nil
		}
		// The migration lock keeps an API from starting halfway.
		return schema.WithMigrationLock(ctx, r.DB, func(conn *gorm.DB) error {
			return conn.Transaction(func(tx *gorm.DB) error {
				return r.forget(ctx, tx, lostObjects, confirmation)
			}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		})
	})
}

func (r *Rotation) forget(ctx context.Context, tx *gorm.DB, lostObjects losses, confirmation string) error {
	record, err := repository.ReadEncryptionKeys(tx)
	if err != nil {
		return err
	}
	columns, _, err := r.lostColumns(ctx, tx)
	if err != nil {
		return err
	}
	lost := slices.Concat(columns, lostObjects)
	if found := lost.confirmation(r.lostKeys(record)); found != confirmation {
		return fmt.Errorf("%w: the list of lost values differs from the confirmed one. Run keys forget without a confirmation and read the new list", ErrForgetRefused)
	}
	if err := r.checkHolders(tx, record, lost); err != nil {
		return err
	}
	if err := schema.CreateEncryptionTables(tx); err != nil {
		return err
	}
	if err := r.empty(ctx, tx, lost); err != nil {
		return err
	}
	for _, value := range lost {
		if err := tx.Exec(`INSERT INTO encryption_forgotten_values (location, digest, forgotten_at) VALUES (?, ?, now())
			ON CONFLICT (location) DO UPDATE SET digest = excluded.digest, forgotten_at = excluded.forgotten_at`,
			value.location, value.digest).Error; err != nil {
			return fmt.Errorf("recording the forgotten values: %w", sanitized(ctx, err))
		}
	}
	active, err := repository.ForgetEncryptionKeys(tx, record, r.Ring)
	if err != nil {
		return err
	}
	r.printf("%d values and objects were given up. The active key is %s. Start the installation, then enter the emptied secrets again.", len(lost), active)
	return nil
}

// lostKeys are the keys of the record that are neither retired nor given up and that no held key
// opens, whether or not a stored value still uses them. A start needs each of them, so they are listed
// and given up beside the values.
func (r *Rotation) lostKeys(record []models.EncryptionKey) []string {
	var ids []string
	for _, key := range repository.LostEncryptionKeys(record, r.Ring) {
		ids = append(ids, key.KeyID)
	}
	slices.Sort(ids)
	return ids
}

// checkHolders refuses while a running process still holds a key that would be forgotten: then the
// key is not lost.
func (r *Rotation) checkHolders(tx *gorm.DB, record []models.EncryptionKey, lost losses) error {
	if len(record) == 0 {
		return nil
	}
	holders, err := repository.LiveEncryptionKeyHolders(tx)
	if err != nil {
		return err
	}
	named := slices.Concat(lost.keyIDs(), r.lostKeys(record))
	for _, holder := range holders {
		for _, id := range named {
			if slices.Contains(holder.KeyIDs, id) {
				return fmt.Errorf("%w: key %s is not lost, the running %s %s holds it. Add it to ENCRYPTION_KEY_PREVIOUS", ErrForgetRefused, id, holder.Component, holder.InstanceID)
			}
		}
	}
	return nil
}

// lostColumns finds the column values that no held key opens. unclear are the VCS tokens that can be
// plaintext, which are never given up here.
func (r *Rotation) lostColumns(ctx context.Context, db *gorm.DB) (lost losses, unclear []string, err error) {
	givenUp, err := givenUpValues(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	columns, err := presentColumns(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range columns {
		err := visitColumn(ctx, db, entry, "", func(row storedColumn) error {
			err := row.values(func(member, sealed string) error {
				location := row.location(member)
				// Decrypt accepts an empty value, but a prefix with nothing behind it has lost its content.
				if _, err := r.Ring.Decrypt(sealed); err == nil && sealed != "" || isGivenUp(givenUp, location, sealed) {
					return nil
				}
				if entry.MayBeLegacyPlaintext && !crypto.IsSealedEnvelope(sealed) {
					unclear = append(unclear, location)
					return nil
				}
				id, _ := crypto.SealedKeyID(sealed)
				sum := sha256.Sum256([]byte(sealed))
				lost = append(lost, lostValue{
					location: location, table: entry.Table + "." + entry.Column, keyID: id, digest: sum[:], delivery: entry.DeliverySecret,
				})
				return nil
			})
			if errors.Is(err, errColumnFormat) {
				return fmt.Errorf("reading %s: %w", row.location(""), err)
			}
			return err
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return lost, unclear, nil
}

// lostObjects finds the stored objects that no held key opens, in bounded memory.
func (r *Rotation) lostObjects(ctx context.Context) (losses, error) {
	givenUp, err := givenUpValues(ctx, r.DB)
	if err != nil {
		return nil, err
	}
	var lost losses
	err = visitObjects(ctx, r.Store, func(kind string, object storage.ObjectInfo) error {
		if kind == unknownKind {
			r.printf("Not checked: %s looks sealed and is of a kind this release does not know.", object.Key)
			return nil
		}
		opens, err := schema.SealedObjectOpens(ctx, r.Store, r.Ring, kind, object.Key)
		if errors.Is(err, storage.ErrNotFound) || err == nil && opens {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading object %s: %w", object.Key, err)
		}
		id, err := objectKeyID(ctx, r.Store, object.Key)
		if err != nil {
			return fmt.Errorf("reading object %s: %w", object.Key, err)
		}
		digest, err := objectDigest(ctx, r.Store, object.Key)
		if err != nil {
			return fmt.Errorf("reading object %s: %w", object.Key, err)
		}
		location := objectLocation(object.Key)
		if string(givenUp[location]) != string(digest) {
			lost = append(lost, lostValue{location: location, table: "objects: " + kind, keyID: id, digest: digest, object: true})
		}
		return nil
	})
	return lost, err
}

func objectDigest(ctx context.Context, store storage.Client, key string) ([]byte, error) {
	body, err := store.GetStream(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	sum := sha256.New()
	if _, err := io.Copy(sum, body); err != nil {
		return nil, err
	}
	return sum.Sum(nil), nil
}

// empty clears the confirmed column values. A delivery secret stays unreadable, because an empty one
// means that the delivery goes out unsigned.
func (r *Rotation) empty(ctx context.Context, tx *gorm.DB, lost losses) error {
	confirmed := make(map[string][]byte, len(lost))
	for _, value := range lost {
		if !value.delivery && !value.object {
			confirmed[value.location] = value.digest
		}
	}
	columns, err := presentColumns(ctx, tx)
	if err != nil {
		return err
	}
	emptied := 0
	for _, entry := range columns {
		if entry.DeliverySecret {
			continue
		}
		// The rows are collected first: they are changed below on the same connection.
		var rows []storedColumn
		if err := visitColumn(ctx, tx, entry, "", func(row storedColumn) error {
			affected := false
			err := row.values(func(member, sealed string) error {
				affected = affected || isGivenUp(confirmed, row.location(member), sealed)
				return nil
			})
			if affected {
				rows = append(rows, row)
			}
			return err
		}); err != nil {
			return err
		}
		for _, row := range rows {
			next, err := row.rewrite(func(member, sealed string) (string, error) {
				if isGivenUp(confirmed, row.location(member), sealed) {
					emptied++
					return "", nil
				}
				return sealed, nil
			})
			if err != nil {
				return fmt.Errorf("emptying %s: %w", row.location(""), err)
			}
			written, err := row.replaceIn(ctx, tx, next, true)
			if err != nil {
				return err
			}
			if !written {
				return fmt.Errorf("%w: %s changed meanwhile", ErrForgetRefused, row.location(""))
			}
		}
	}
	if emptied != len(confirmed) {
		return fmt.Errorf("%w: %d of %d values were found again", ErrForgetRefused, emptied, len(confirmed))
	}
	return nil
}

func (r *Rotation) printLosses(lost losses, unclear, lostKeys []string) {
	for _, location := range unclear {
		r.printf("Ambiguous VCS token: %s. It is not given up here. Reconnect it, or see keys reencrypt --vcs-legacy-plaintext.", location)
	}
	if len(lost) == 0 && len(lostKeys) == 0 {
		r.printf("Every value and object opens with a held key. There is nothing to forget.")
		return
	}
	byTable := map[string]losses{}
	for _, value := range lost {
		byTable[value.table] = append(byTable[value.table], value)
	}
	for _, table := range slices.Sorted(maps.Keys(byTable)) {
		outcome := "will be emptied"
		switch first := byTable[table][0]; {
		case first.object:
			outcome = "stay in place and stay unreadable"
		case first.delivery:
			outcome = "stay unreadable, so their deliveries stay refused until somebody sets a new secret"
		}
		r.printf("%s: %d %s", table, len(byTable[table]), outcome)
		for _, value := range byTable[table] {
			r.printf("  %s", value.location)
		}
	}
	if ids := lost.keyIDs(); len(ids) > 0 {
		r.printf("Keys these values name: %s", strings.Join(ids, ", "))
	}
	if len(lostKeys) > 0 {
		r.printf("Recorded keys that no held key opens, and that will be given up: %s", strings.Join(lostKeys, ", "))
	}
	r.printf("No held key opens the values and keys above. If you still have their key, add it to ENCRYPTION_KEY_PREVIOUS instead.")
	r.printf("To give them up, run: stackweaver-api keys forget --accept-data-loss %s", lost.confirmation(lostKeys))
}
