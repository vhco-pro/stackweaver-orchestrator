// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// configureAuditSchema passes DATABASE_SCHEMA, `public` when unset, to models.SetAuditSchema before the
// process's first query, so every audit read uses the schema the API and the dev seeder use.
func configureAuditSchema(getenv func(string) string) error {
	name := getenv("DATABASE_SCHEMA")
	if name == "" {
		name = "public"
	}
	if err := models.SetAuditSchema(name); err != nil {
		return fmt.Errorf("configuring the audit schema from DATABASE_SCHEMA: %w", err)
	}
	return nil
}

type schemaWaitTiming struct {
	interval      time.Duration
	checkTimeout  time.Duration
	failureWindow time.Duration
}

var defaultSchemaWaitTiming = schemaWaitTiming{
	interval:      5 * time.Second,
	checkTimeout:  10 * time.Second,
	failureWindow: 2 * time.Minute,
}

var errSchemaWaitTimeout = errors.New("schema checks exceeded the failure window")

// waitForDatabaseSchema keeps the retry diagnostics off the check loop so a full
// output pipe cannot prevent a database failure from ending startup. It also waits for the key
// record, and ends with ErrEncryptionKeyRefused when keyring does not match it.
func waitForDatabaseSchema(ctx context.Context, db *gorm.DB, keyring *crypto.Keyring, timing schemaWaitTiming) error {
	db = db.Session(&gorm.Session{Logger: db.Logger.LogMode(gormlogger.Silent)})
	messages := make(chan string, 1)
	defer close(messages)
	go func() {
		for message := range messages {
			logger.Warn(message)
		}
	}()
	return waitForSchema(ctx, func(ctx context.Context) ([]string, error) {
		missing, err := schemaReady(ctx, db)
		if err != nil || len(missing) != 0 {
			return missing, err
		}
		err = repository.UseRecordedEncryptionKey(db.WithContext(ctx), keyring)
		if errors.Is(err, repository.ErrEncryptionKeysUninitialized) {
			return []string{"encryption key record"}, nil
		}
		return nil, err
	}, timing, func(format string, args ...any) {
		select {
		case messages <- fmt.Sprintf(format, args...):
		default:
		}
	})
}

// waitForSchema retries until the API publishes this release's schema. A
// successful check, even one that reports missing schema, ends any failure streak.
func waitForSchema(ctx context.Context, check func(context.Context) ([]string, error), timing schemaWaitTiming, logf func(string, ...any)) error {
	var failureDeadline time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := time.Now()
		if !failureDeadline.IsZero() && !started.Before(failureDeadline) {
			return errSchemaWaitTimeout
		}
		checkDeadline := started.Add(timing.checkTimeout)
		if !failureDeadline.IsZero() && failureDeadline.Before(checkDeadline) {
			checkDeadline = failureDeadline
		}
		checkCtx, cancel := context.WithDeadline(ctx, checkDeadline)
		missing, err := check(checkCtx)
		if err == nil {
			err = checkCtx.Err()
		}
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var newer *schema.NewerVersionError
		if errors.As(err, &newer) || errors.Is(err, repository.ErrEncryptionKeyRefused) {
			return err
		}

		delay := timing.interval
		if err != nil {
			if failureDeadline.IsZero() {
				failureDeadline = started.Add(timing.failureWindow)
			}
			remaining := time.Until(failureDeadline)
			if remaining <= 0 {
				return errSchemaWaitTimeout
			}
			delay = min(delay, remaining)
			logf("Waiting for the database schema: %v", err)
		} else {
			failureDeadline = time.Time{}
			if len(missing) == 0 {
				return nil
			}
			shown := missing[:min(len(missing), 5)]
			logf("Waiting for the API to migrate the database to this release: %d tables or columns missing (%s)", len(missing), strings.Join(shown, ", "))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// schemaReady is the orchestrator's wait condition (#1119): the database has published this release's
// schema version and has every table and column this release reads. A version below its own, absent
// or empty means the API has not finished migrating: the missing list names it. A published or
// in-progress version above its own means a newer release migrated, or started migrating, the
// database: a *schema.NewerVersionError, which ends the wait.
func schemaReady(ctx context.Context, db *gorm.DB) ([]string, error) {
	binary, err := schema.BinaryVersion()
	if err != nil {
		return nil, err
	}
	published, inProgress, err := schema.RecordedVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	if err := schema.CheckVersion(binary, published, inProgress); err != nil {
		return nil, err
	}
	if published < binary {
		return []string{fmt.Sprintf("schema version %d (recorded %d)", binary, published)}, nil
	}
	return models.MissingSchema(db.WithContext(ctx))
}
