// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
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

// schemaCheck is the catalog half of the check the orchestrator waits on (schemaReady makes it once
// the schema version is published): every table, column and audit object this release reads. It
// passes ctx to MissingSchema through the handle, so a stop signal also cancels a check that waits on
// a lock.
func schemaCheck(ctx context.Context, db *gorm.DB) func() ([]string, error) {
	return func() ([]string, error) { return models.MissingSchema(db.WithContext(ctx)) }
}

// schemaWaitInterval is how often the orchestrator checks the schema while it waits.
const schemaWaitInterval = 5 * time.Second

// waitForSchema returns once check reports nothing missing: the API, which owns the migrations,
// has migrated the database to this release. The orchestrator reads that schema directly, and on an
// upgrade it can start before the API has finished migrating (Compose starts it beside the API,
// Helm rolls its Deployment beside the API's), so its start-time sweeps of the previous release's
// work would otherwise fail on a column that is not there yet and wait a whole sweep interval for
// their next try. A failing check (the database not reachable yet) is retried the same way. It
// returns ctx's error when ctx ends first.
func waitForSchema(ctx context.Context, check func() ([]string, error), interval time.Duration, logf func(string, ...any)) error {
	for {
		missing, err := check()
		var newer *schema.NewerVersionError
		switch {
		case errors.As(err, &newer):
			return err
		case err != nil:
			logf("Waiting for the database schema: %v", err)
		case len(missing) == 0:
			return nil
		default:
			shown := missing
			if len(shown) > 5 {
				shown = shown[:5]
			}
			logf("Waiting for the API to migrate the database to this release: %d tables or columns missing (%s)", len(missing), strings.Join(shown, ", "))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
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
	return schemaCheck(ctx, db)()
}
