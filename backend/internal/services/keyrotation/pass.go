// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// SettledAfter is how long an installation has sealed with the active key alone before a pass can
// count for retiring an earlier one. No request or background step holds a sealed value longer than
// this before it commits.
const SettledAfter = 15 * time.Minute

var (
	// ErrSuperseded reports a pass during which another key became the active one.
	ErrSuperseded = errors.New("another encryption key became the active key while the pass ran. Run keys reencrypt again")
	// ErrPassIncomplete reports a pass that left something under an earlier key.
	ErrPassIncomplete = errors.New("the pass did not re-encrypt everything")
	// ErrBusy reports another keys command that is still running.
	ErrBusy = errors.New("another keys command is running against this installation")
)

// Rotation runs the commands that change stored values. Ring holds the configured keys and seals
// with the recorded active one.
type Rotation struct {
	DB    *gorm.DB
	Store storage.Client
	Ring  *crypto.Keyring
	Out   io.Writer

	// afterRead and beforeObjectWrite run between the read of a value or an object and its write. Only
	// tests set them.
	afterRead         func(location string)
	beforeObjectWrite func(key string)
}

func (r *Rotation) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(r.Out, format+"\n", args...)
}

// exclusive runs fn while no other keys command changes the installation. The lock belongs to a
// database session, so it ends with a killed command.
func (r *Rotation) exclusive(ctx context.Context, fn func() error) error {
	return r.DB.WithContext(ctx).Connection(func(conn *gorm.DB) error {
		var got bool
		if err := conn.Raw("SELECT pg_try_advisory_lock(hashtextextended('stackweaver-keys-command', 0))").Scan(&got).Error; err != nil {
			return fmt.Errorf("taking the keys command lock: %w", sanitized(ctx, err))
		}
		if !got {
			return ErrBusy
		}
		defer conn.WithContext(context.WithoutCancel(ctx)).Exec("SELECT pg_advisory_unlock(hashtextextended('stackweaver-keys-command', 0))")
		return fn()
	})
}

// ReencryptOptions selects what a pass treats specially.
type ReencryptOptions struct {
	// VCSLegacyPlaintext seals the VCS tokens that carry no key ID and open with no held key, as the
	// plaintext tokens of an installation from before tokens were encrypted.
	VCSLegacyPlaintext bool
}

type pass struct {
	*Rotation
	opts     ReencryptOptions
	run      models.EncryptionReencryptRun
	givenUp  map[string][]byte
	files    *objectFiles
	objectDB *gorm.DB
	problems int64
	unclear  int64
	sealed   int64
}

// Reencrypt seals everything that is not under the active key again: first the columns, then the
// stored objects. A value it cannot open is named and counted, and the pass goes on. It selects by
// what a value is sealed with, so a second run continues where a stopped one ended.
func (r *Rotation) Reencrypt(ctx context.Context, opts ReencryptOptions) error {
	return r.exclusive(ctx, func() error {
		p := &pass{Rotation: r, opts: opts}
		if err := p.start(ctx); err != nil {
			return err
		}
		err := p.columns(ctx)
		if err == nil {
			err = p.objects(ctx)
		}
		return p.finish(ctx, err)
	})
}

func (p *pass) start(ctx context.Context) error {
	active, err := repository.ActiveEncryptionKey(p.DB.WithContext(ctx))
	if err != nil {
		return err
	}
	if active.KeyID != p.Ring.SealingKeyID() {
		return ErrSuperseded
	}
	if p.givenUp, err = givenUpValues(ctx, p.DB); err != nil {
		return err
	}
	settled, err := sealingSettled(ctx, p.DB, active)
	if err != nil {
		return err
	}
	p.run = models.EncryptionReencryptRun{
		ID: uuid.New(), TargetKeyID: active.KeyID, TargetSeq: active.Seq, Settled: settled == "",
		Status: models.ReencryptRunning,
	}
	if err := p.DB.WithContext(ctx).Omit("StartedAt").Create(&p.run).Error; err != nil {
		return fmt.Errorf("recording the pass: %w", sanitized(ctx, err))
	}
	p.printf("Re-encrypting under the active key %s.", active.KeyID)
	if settled != "" {
		p.printf("This pass does not count for keys retire yet: %s.", settled)
	}
	return nil
}

// sealingSettled says why values under an earlier key can still be on their way into the database,
// or nothing when they cannot.
func sealingSettled(ctx context.Context, db *gorm.DB, active models.EncryptionKey) (string, error) {
	now, err := databaseTime(ctx, db)
	if err != nil {
		return "", err
	}
	if active.PromotedAt != nil && now.Before(active.PromotedAt.Add(SettledAfter)) {
		return fmt.Sprintf("key %s became the active key less than 15 minutes ago", active.KeyID), nil
	}
	holders, err := repository.LiveEncryptionKeyHolders(db.WithContext(ctx))
	if err != nil {
		return "", err
	}
	for _, holder := range holders {
		if holder.SealingKeyID != active.KeyID || now.Before(holder.SealingSince.Add(SettledAfter)) {
			return fmt.Sprintf("%s %s has not sealed with the active key for 15 minutes", holder.Component, holder.InstanceID), nil
		}
	}
	return "", nil
}

func databaseTime(ctx context.Context, db *gorm.DB) (time.Time, error) {
	var now time.Time
	if err := db.WithContext(ctx).Raw("SELECT clock_timestamp()").Scan(&now).Error; err != nil {
		return now, fmt.Errorf("reading the database time: %w", sanitized(ctx, err))
	}
	return now, nil
}

// checkTarget ends the pass when its key is no longer the active one.
func (p *pass) checkTarget(ctx context.Context) error {
	active, err := repository.ActiveEncryptionKey(p.DB.WithContext(ctx))
	if err != nil {
		return err
	}
	if active.Seq != p.run.TargetSeq {
		return ErrSuperseded
	}
	return nil
}

func (p *pass) fail(location, reason string) {
	p.problems++
	p.printf("Failed: %s: %s", location, reason)
}

// finish records how the pass ended. A stopped or superseded pass is recorded as that, whatever it
// did before, and a pass counts as complete only while its key is still the active one.
func (p *pass) finish(ctx context.Context, cause error) error {
	p.run.Failures = p.problems
	switch {
	case errors.Is(cause, ErrSuperseded):
		p.run.Status = models.ReencryptSuperseded
	case cause != nil:
		p.run.Status = models.ReencryptStopped
	case p.problems > 0 || p.unclear > 0:
		p.run.Status = models.ReencryptFailed
		cause = fmt.Errorf("%w: %d failed, %d ambiguous VCS tokens left as they are", ErrPassIncomplete, p.problems, p.unclear)
	default:
		p.run.Status = models.ReencryptComplete
	}
	// The outcome is recorded after a cancelled context as well.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := p.DB.WithContext(recordCtx).Transaction(func(tx *gorm.DB) error {
		if p.run.Status == models.ReencryptComplete {
			// The lock keeps a promotion from passing between this check and the record.
			active, err := repository.LockActiveEncryptionKey(tx)
			if err != nil {
				return err
			}
			if active.Seq != p.run.TargetSeq {
				p.run.Status, cause = models.ReencryptSuperseded, ErrSuperseded
			}
		}
		return tx.Exec(`UPDATE encryption_reencrypt_runs SET status = ?, finished_at = clock_timestamp(),
			columns_rewritten = ?, columns_skipped = ?, objects_rewritten = ?, objects_skipped = ?, failures = ? WHERE id = ?`,
			p.run.Status, p.run.ColumnsRewritten, p.run.ColumnsSkipped, p.run.ObjectsRewritten, p.run.ObjectsSkipped, p.run.Failures, p.run.ID).Error
	})
	if err != nil {
		return errors.Join(cause, fmt.Errorf("recording the end of the pass: %w", sanitized(recordCtx, err)))
	}
	p.printf("Pass %s. Columns: %d rows re-encrypted, %d changed meanwhile. Objects: %d re-encrypted, %d changed meanwhile. Failures: %d.",
		p.run.Status, p.run.ColumnsRewritten, p.run.ColumnsSkipped, p.run.ObjectsRewritten, p.run.ObjectsSkipped, p.problems)
	return cause
}

func (p *pass) columns(ctx context.Context) error {
	columns, err := everyColumn(ctx, p.DB)
	if err != nil {
		return err
	}
	for _, entry := range columns {
		if err := p.checkTarget(ctx); err != nil {
			return err
		}
		read := 0
		checked := func(convert func(context.Context, storedColumn) error) func(storedColumn) error {
			return func(row storedColumn) error {
				if read++; read%columnPage == 0 {
					if err := p.checkTarget(ctx); err != nil {
						return err
					}
				}
				return convert(ctx, row)
			}
		}
		if err := visitColumn(ctx, p.DB, entry, p.run.TargetKeyID, checked(p.reencryptRow)); err != nil {
			return err
		}
		if entry.Format == crypto.SealedPrefixedText {
			if err := visitRows(ctx, p.DB, entry, unsealedSQL(entry), nil, checked(p.sealRow)); err != nil {
				return err
			}
		}
	}
	if p.sealed > 0 {
		p.printf("Sealed %d values that were stored without encryption.", p.sealed)
	}
	return nil
}

// sealRow seals a value from before its column was sealed. The start of the API does this as well, so
// the pass finds one only when that did not finish or an earlier release wrote it since.
func (p *pass) sealRow(ctx context.Context, row storedColumn) error {
	sealed, err := p.Ring.Encrypt(row.Value)
	if err != nil {
		return fmt.Errorf("sealing %s: %w", row.location(""), err)
	}
	written, err := p.store(ctx, row, row.entry.Prefix+sealed)
	if written {
		p.sealed++
	}
	return err
}

// store writes a row's new value unless the row changed since it was read.
func (p *pass) store(ctx context.Context, row storedColumn, next string) (bool, error) {
	if p.afterRead != nil {
		p.afterRead(row.location(""))
	}
	written, err := row.replaceIn(ctx, p.DB, next, false)
	switch {
	case err != nil:
		return false, err
	case written:
		p.run.ColumnsRewritten++
	default:
		p.run.ColumnsSkipped++
	}
	return written, nil
}

func (p *pass) reencryptRow(ctx context.Context, row storedColumn) error {
	changed := false
	next, err := row.rewrite(func(member, sealed string) (string, error) {
		if p.Ring.UnderSealingKey(sealed) {
			return sealed, nil
		}
		location := row.location(member)
		if isGivenUp(p.givenUp, location, sealed) {
			return sealed, nil
		}
		plain, err := p.Ring.Decrypt(sealed)
		switch {
		case err == nil && plain != "":
		case row.entry.MayBeLegacyPlaintext && !crypto.IsSealedEnvelope(sealed):
			if !p.opts.VCSLegacyPlaintext {
				p.unclear++
				p.printf("Ambiguous VCS token: %s. No held key opens it: it is a plaintext token or its key is missing.", location)
				return sealed, nil
			}
			plain = sealed
		default:
			p.fail(location, openFailure(sealed))
			return sealed, nil
		}
		resealed, err := p.Ring.Encrypt(plain)
		if err != nil {
			return "", fmt.Errorf("sealing %s: %w", location, err)
		}
		changed = true
		return resealed, nil
	})
	if errors.Is(err, errColumnFormat) {
		p.fail(row.location(""), err.Error())
		return nil
	}
	if err != nil || !changed {
		return err
	}
	_, err = p.store(ctx, row, next)
	return err
}

// openFailure says why a value does not open, for a person. It names the key and never the value.
func openFailure(sealed string) string {
	id, named := crypto.SealedKeyID(sealed)
	switch {
	case sealed == "":
		return "it has the marker of a sealed value and nothing after it"
	case named:
		return "it does not open with key " + id + " or that key is not held"
	case crypto.IsSealedEnvelope(sealed):
		return "its envelope is damaged"
	default:
		return "no held key opens it"
	}
}

// givenUpValues returns what keys forget gave up: the digest of the ciphertext by location. A value
// stored there since is another value and counts again.
func givenUpValues(ctx context.Context, db *gorm.DB) (map[string][]byte, error) {
	var exists bool
	if err := db.WithContext(ctx).Raw("SELECT to_regclass(format('%I.encryption_forgotten_values', current_schema())) IS NOT NULL").Scan(&exists).Error; err != nil {
		return nil, fmt.Errorf("reading the forgotten values: %w", sanitized(ctx, err))
	}
	if !exists {
		return map[string][]byte{}, nil
	}
	var rows []models.EncryptionForgottenValue
	if err := db.WithContext(ctx).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("reading the forgotten values: %w", sanitized(ctx, err))
	}
	values := make(map[string][]byte, len(rows))
	for _, row := range rows {
		values[row.Location] = row.Digest
	}
	return values, nil
}

func isGivenUp(values map[string][]byte, location, sealed string) bool {
	digest, ok := values[location]
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(sealed))
	return string(digest) == string(sum[:])
}
