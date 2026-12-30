// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyrotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// ErrRetireRefused reports a key that something can still need.
var ErrRetireRefused = errors.New("the key cannot be retired yet")

// recountDelay is how long after a pass the values are counted. A request that read a value just
// before the pass sealed it again can still store the earlier ciphertext.
var recountDelay = time.Minute

func refuseRetire(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRetireRefused, fmt.Sprintf(format, args...))
}

// Retire marks a key that nothing needs any more, after which it may leave the configuration. Every
// condition that does not hold is an ErrRetireRefused that names it.
func (r *Rotation) Retire(ctx context.Context, keyID string) error {
	return r.exclusive(ctx, func() error {
		db := r.DB.WithContext(ctx)
		record, err := repository.ReadEncryptionKeys(db)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(record, func(key models.EncryptionKey) bool { return key.KeyID == keyID })
		if at < 0 {
			return refuseRetire("the installation has no key %s. keys status lists its keys", keyID)
		}
		switch key := record[at]; {
		case key.ForgottenAt != nil:
			return refuseRetire("key %s is a forgotten key. It may already leave the configuration", keyID)
		case key.RetiredAt != nil:
			r.printf("Key %s is already a retired key. It may leave the configuration.", keyID)
			return nil
		}
		active, run, err := r.checkRetire(ctx, db, record, keyID)
		if err != nil {
			return err
		}
		if err := r.waitForRequests(ctx, *run.FinishedAt); err != nil {
			return err
		}
		if err := r.checkOpenTransactions(ctx, run); err != nil {
			return err
		}
		if _, err := everyColumn(ctx, r.DB); err != nil {
			return err
		}
		counts, err := CountColumns(ctx, r.DB, r.Ring)
		if err != nil {
			return err
		}
		switch {
		case counts.ByKey[keyID] > 0:
			return refuseRetire("%d values are still sealed with key %s. Run keys reencrypt again", counts.ByKey[keyID], keyID)
		case counts.Legacy > 0:
			return refuseRetire("%d legacy values name no key. Run keys reencrypt again", counts.Legacy)
		case counts.Malformed > 0:
			return refuseRetire("%d values have a damaged envelope, so the key they need is unknown", counts.Malformed)
		case len(counts.AmbiguousVCSTokens) > 0:
			return refuseRetire("%d VCS tokens open with no held key: %s", len(counts.AmbiguousVCSTokens), strings.Join(counts.AmbiguousVCSTokens, ", "))
		}
		objects, err := countObjectKeys(ctx, r.DB, r.Store)
		if err != nil {
			return err
		}
		if objects[keyID] > 0 {
			return refuseRetire("%d objects are still sealed with key %s. Run keys reencrypt again", objects[keyID], keyID)
		}
		if objects[""] > 0 {
			return refuseRetire("%d objects look sealed and name no key. Run keys reencrypt again", objects[""])
		}
		// The heartbeats wait for this lock, so the conditions are read again and hold when the key is
		// marked. The count above is not repeated: nothing seals with the key any more.
		if err := db.Transaction(func(tx *gorm.DB) error {
			locked, err := repository.LockActiveEncryptionKey(tx)
			if err != nil {
				return err
			}
			if locked.Seq != active.Seq {
				return refuseRetire("another key became the active key meanwhile")
			}
			if record, err = repository.ReadEncryptionKeys(tx); err != nil {
				return err
			}
			if _, _, err := r.checkRetire(ctx, tx, record, keyID); err != nil {
				return err
			}
			return repository.RetireEncryptionKey(tx, keyID)
		}); err != nil {
			return err
		}
		r.printf("Key %s is now a retired key. You may take it out of ENCRYPTION_KEY_PREVIOUS and restart.", keyID)
		return nil
	})
}

// checkRetire checks everything but the stored values and returns the pass that proves them.
func (r *Rotation) checkRetire(ctx context.Context, db *gorm.DB, record []models.EncryptionKey, keyID string) (models.EncryptionKey, models.EncryptionReencryptRun, error) {
	var run models.EncryptionReencryptRun
	at := slices.IndexFunc(record, func(key models.EncryptionKey) bool { return key.Active })
	if at < 0 {
		return models.EncryptionKey{}, run, repository.EncryptionKeyRefusal("the encryption key record")
	}
	active := record[at]
	if active.KeyID == keyID {
		return active, run, refuseRetire("key %s is the active key", keyID)
	}
	now, err := databaseTime(ctx, db)
	if err != nil {
		return active, run, err
	}
	if previous, until := repository.SigningWindow(record, now); previous == keyID {
		return active, run, refuseRetire("its signing window is open until %s. keys end-signing-window ends it now", until.UTC().Format(time.RFC3339))
	}
	reason, err := sealingSettled(ctx, db, active)
	if err != nil {
		return active, run, err
	}
	if reason != "" {
		return active, run, refuseRetire("%s", reason)
	}
	err = db.WithContext(ctx).Where("target_seq = ? AND status = ? AND settled AND failures = 0", active.Seq, models.ReencryptComplete).
		Order("started_at DESC").Take(&run).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return active, run, refuseRetire("no complete keys reencrypt pass for the active key %s was started after every process had sealed with it for 15 minutes", active.KeyID)
	}
	if err != nil {
		return active, run, fmt.Errorf("reading the re-encryption passes: %w", sanitized(ctx, err))
	}
	return active, run, nil
}

func (r *Rotation) waitForRequests(ctx context.Context, finished time.Time) error {
	now, err := databaseTime(ctx, r.DB)
	if err != nil {
		return err
	}
	wait := finished.Add(recountDelay).Sub(now)
	if wait <= 0 {
		return nil
	}
	r.printf("Waiting %s for requests that began before the pass ended.", wait.Round(time.Second))
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// checkOpenTransactions refuses while a transaction from before the end of the pass is open. What it
// writes shows in no count until it commits.
func (r *Rotation) checkOpenTransactions(ctx context.Context, run models.EncryptionReencryptRun) error {
	var open int64
	if err := r.DB.WithContext(ctx).Raw(`SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND backend_type = 'client backend' AND pid <> pg_backend_pid() AND xact_start < ?`, *run.FinishedAt).Scan(&open).Error; err != nil {
		return fmt.Errorf("looking for open transactions: %w", sanitized(ctx, err))
	}
	if open > 0 {
		return refuseRetire("%d database transactions from before the end of the pass are still open. Run the command again when they have ended", open)
	}
	// PostgreSQL shows the transactions of another role to a superuser or a member of pg_read_all_stats
	// only. Without that every other session reads as empty, and the count above proves nothing. A worker
	// that belongs to no role, such as autovacuum, is hidden as well but has no user ID, so it is left out.
	var hidden int64
	if err := r.DB.WithContext(ctx).Raw(`SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid() AND usesysid IS NOT NULL AND backend_type IS NULL AND state IS NULL`).Scan(&hidden).Error; err != nil {
		return fmt.Errorf("looking for open transactions: %w", sanitized(ctx, err))
	}
	if hidden > 0 {
		return refuseRetire("%d database sessions of another role are hidden from this command, so their transactions cannot be checked. Run keys retire as the database user of the API, or as a member of pg_read_all_stats", hidden)
	}
	return nil
}
