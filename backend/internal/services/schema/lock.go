// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package schema

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"

	"github.com/michielvha/logger"
	"gorm.io/gorm"
)

// lockKey names the session advisory lock held for the whole migration.
const lockKey = "stackweaver.schema_migration"

// ApplicationName names the migrating session in pg_stat_activity.
const ApplicationName = "stackweaver-migrate"

// ErrSessionAffinity reports a migration whose statements did not all reach the session that holds the
// lock, which happens behind a transaction-mode connection pooler.
var ErrSessionAffinity = errors.New("the migrating database session no longer holds the migration lock: " +
	"migration needs a direct or session-mode PostgreSQL connection, not a transaction-mode pooler")

// sessionSettings let the server end the session of a holder whose host vanished, idle (keepalives)
// or mid-statement (connection check).
var sessionSettings = []string{
	"SET application_name = '" + ApplicationName + "'",
	"SET tcp_keepalives_idle = 30",
	"SET tcp_keepalives_interval = 10",
	"SET tcp_keepalives_count = 3",
	"SET tcp_user_timeout = 60000",
	"SET client_connection_check_interval = 10000",
}

// WithMigrationLock runs fn on a session that holds the migration lock, which every API start and the
// migrate command wait for. It waits for a migration that is running.
func WithMigrationLock(ctx context.Context, db *gorm.DB, fn func(conn *gorm.DB) error) error {
	return withLockedSession(ctx, db, false, fn)
}

// withLockedSession pins one pool connection, takes the migration lock on it and runs fn with a handle
// bound to that connection. Afterwards it unlocks and discards the physical connection, so neither the
// lock nor the session settings can reach the pool. A broken session fails every later statement:
// a *sql.Conn never reconnects.
func withLockedSession(ctx context.Context, db *gorm.DB, twoRole bool, fn func(conn *gorm.DB) error) error {
	return db.WithContext(ctx).Connection(func(pinned *gorm.DB) error {
		sqlConn, _ := pinned.Statement.ConnPool.(*sql.Conn)
		defer discard(sqlConn)
		// A fresh statement on the pinned connection: the handle Connection passes reuses one statement
		// across calls, so a Scan would leave state behind for the next caller, such as AutoMigrate.
		conn := pinned.Session(&gorm.Session{NewDB: true})
		for _, s := range sessionSettings {
			if err := conn.Exec(s).Error; err != nil {
				return fmt.Errorf("preparing the migration session: %w", err)
			}
		}
		if twoRole {
			if err := checkMigrationSearchPath(conn); err != nil {
				return err
			}
		}
		if err := takeLock(ctx, conn); err != nil {
			return err
		}
		defer unlock(ctx, sqlConn)
		if err := checkLockHeld(conn); err != nil {
			return err
		}
		return fn(conn)
	})
}

// lockPollInterval is how often a migrator that found the lock taken asks for it again.
const lockPollInterval = 500 * time.Millisecond

// takeLock takes the migration lock, asking again until it is free or ctx ends. It never waits inside
// a statement: CREATE INDEX CONCURRENTLY, which the holder may be running, waits for every statement
// open in the database, so a blocking pg_advisory_lock here would deadlock with it.
func takeLock(ctx context.Context, conn *gorm.DB) error {
	for waiting := false; ; waiting = true {
		var got bool
		if err := conn.Raw(`SELECT pg_catalog.pg_try_advisory_lock(pg_catalog.hashtextextended(?, 0))`, lockKey).Scan(&got).Error; err != nil {
			return fmt.Errorf("taking the migration lock: %w", err)
		}
		if got {
			return nil
		}
		if !waiting {
			logger.Info("Waiting for another process to finish migrating the database")
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the migration lock: %w", ctx.Err())
		case <-time.After(lockPollInterval):
		}
	}
}

// checkLockHeld fails with ErrSessionAffinity when the current backend does not hold the lock.
func checkLockHeld(db *gorm.DB) error {
	var held bool
	err := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks
		WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid() AND granted
		  AND ((classid::bigint << 32) | objid::bigint) = pg_catalog.hashtextextended(?, 0))`, lockKey).Scan(&held).Error
	if err != nil {
		return fmt.Errorf("checking the migration lock: %w", err)
	}
	if !held {
		return ErrSessionAffinity
	}
	return nil
}

// unlock releases the lock under its own short deadline, since the caller's context may be cancelled.
func unlock(parent context.Context, conn *sql.Conn) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_unlock(pg_catalog.hashtextextended($1, 0))`, lockKey); err != nil {
		logger.Warnf("Releasing the migration lock: %v (the connection is discarded, which releases it)", err)
	}
}

// discard marks the physical connection bad, so closing it removes it from the pool.
func discard(conn *sql.Conn) {
	if conn == nil {
		return
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}
