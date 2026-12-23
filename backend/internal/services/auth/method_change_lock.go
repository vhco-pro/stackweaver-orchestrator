// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"cmp"
	"context"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/failure"
	"gorm.io/gorm"
)

// lockWait bounds asking for the lock, which waits for a database connection when all are in use.
const lockWait = 5 * time.Second

// MethodChangeLock lets one change to a user's sign-in methods run at a time, across the API
// replicas that share the database. The methods live in Zitadel, and the user may not have a
// Stackweaver account yet, so there is no row to lock and the lock is an advisory one.
type MethodChangeLock struct {
	db   *gorm.DB
	wait time.Duration
}

// NewMethodChangeLock returns the lock kept in db.
func NewMethodChangeLock(db *gorm.DB) *MethodChangeLock {
	return &MethodChangeLock{db: db, wait: lockWait}
}

// TryLock takes the lock of the Zitadel user userID and returns what releases it. ok is false
// when it is taken; TryLock does not wait. The lock holds one database connection. ctx and
// the wait limit bound asking for the lock; once taken it is held until release, whatever becomes of ctx.
func (l *MethodChangeLock) TryLock(ctx context.Context, userID string) (release func(), ok bool, err error) {
	// The transaction ends with its context, so it gets one that ctx cancels only until the lock
	// is taken.
	held, cancel := context.WithCancel(context.WithoutCancel(ctx))
	asking, stopAsking := context.WithTimeout(ctx, l.wait)
	defer stopAsking()
	stop := context.AfterFunc(asking, cancel)
	defer func() {
		// Both contexts are asked too: one that has just ended may not have run cancel yet.
		stop()
		ended := cmp.Or(asking.Err(), ctx.Err())
		if ok && ended == nil {
			return
		}
		if ok {
			release()
			release, ok = nil, false
		}
		cancel()
		if ended != nil {
			err = failure.Wrap("asking for the lock", ended)
		}
	}()

	tx := l.db.WithContext(held).Begin()
	if tx.Error != nil {
		return nil, false, failure.Wrap("starting the lock's transaction", tx.Error)
	}
	if err := tx.Raw(`SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))`, "sign-in-methods:"+userID).Scan(&ok).Error; err != nil {
		tx.Rollback()
		return nil, false, failure.Wrap("asking for the lock", err)
	}
	if !ok {
		tx.Rollback()
		return nil, false, nil
	}
	return func() { tx.Rollback(); cancel() }, true, nil
}
