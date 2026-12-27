// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package metrics_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/core/dbconn"
)

// TestOpenDatabase_TheServerEndsWhatTheClientCannot: the collector's deadline is the client's, and the
// request to cancel may never arrive. So the server itself ends a statement on the collector's
// connections soon after that deadline, and one that waits for a lock before it. The statements here
// have no deadline of the client at all.
func TestOpenDatabase_TheServerEndsWhatTheClientCannot(t *testing.T) {
	db := metricsDB(t)
	connector, err := dbconn.Connector(metricsDatabase.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	handle := metrics.OpenDatabase(connector, time.Minute)
	t.Cleanup(func() { _ = handle.Close() })
	wantEnd := func(t *testing.T, statement, code string, after, before time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		_, err := handle.ExecContext(ctx, statement)
		took := time.Since(start)
		if pg, ok := errors.AsType[*pgconn.PgError](err); !ok || pg.Code != code {
			t.Errorf("after %s the statement ended with %v, want the server's error %s", took, err, code)
		}
		if took < after || took > before {
			t.Errorf("the statement ran for %s, want between %s and %s", took, after, before)
		}
	}
	t.Run("a statement that takes too long", func(t *testing.T) {
		wantEnd(t, "SELECT pg_sleep(9)", "57014", 2*time.Second, 4*time.Second)
	})
	t.Run("a table that is locked", func(t *testing.T) {
		tx := db.WithContext(t.Context()).Begin(&sql.TxOptions{})
		defer tx.Rollback()
		if err := tx.Exec("LOCK TABLE work_items IN ACCESS EXCLUSIVE MODE").Error; err != nil {
			t.Fatal(err)
		}
		wantEnd(t, "SELECT count(*) FROM work_items", "55P03", 500*time.Millisecond, 2*time.Second)
	})
	t.Run("the connector's other pools are left alone", func(t *testing.T) {
		pool := sql.OpenDB(connector)
		defer func() { _ = pool.Close() }()
		for _, setting := range []string{"statement_timeout", "lock_timeout"} {
			var limited, value string
			if err := handle.QueryRowContext(t.Context(), "SELECT current_setting($1)", setting).Scan(&limited); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRowContext(t.Context(), "SELECT current_setting($1)", setting).Scan(&value); err != nil {
				t.Fatal(err)
			}
			if limited == "0" || value != "0" {
				t.Errorf("%s is %s for the collector and %s for another pool, want a limit and 0", setting, limited, value)
			}
		}
	})
}
