// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package audit_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// statementLog is a GORM logger that records every statement a session runs.
type statementLog struct {
	mu    sync.Mutex
	stmts []string
}

func (l *statementLog) LogMode(gormlogger.LogLevel) gormlogger.Interface { return l }
func (l *statementLog) Info(context.Context, string, ...any)             {}
func (l *statementLog) Warn(context.Context, string, ...any)             {}
func (l *statementLog) Error(context.Context, string, ...any)            {}
func (l *statementLog) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	s, _ := fc()
	l.mu.Lock()
	l.stmts = append(l.stmts, s)
	l.mu.Unlock()
}

func (l *statementLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.stmts...)
}

func (l *statementLog) inserts() []string {
	var out []string
	for _, s := range l.all() {
		if strings.HasPrefix(strings.TrimSpace(s), "INSERT INTO") {
			out = append(out, s)
		}
	}
	return out
}

// faultConnector wraps the pgx connector: commitLost makes a commit succeed on the server and then
// return an error; failInsertN fails the Nth INSERT locally, before sending it, without breaking the
// connection.
type faultConnector struct {
	inner       driver.Connector
	commitLost  atomic.Bool
	failInsertN atomic.Int32
	inserts     atomic.Int32
}

var errLocal = errors.New("injected local failure before the statement was sent")

func (c *faultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn, c: c}, nil
}

func (c *faultConnector) Driver() driver.Driver { return c.inner.Driver() }

type faultConn struct {
	driver.Conn
	c *faultConnector
}

func (fc *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := fc.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &faultTx{Tx: tx, c: fc.c}, nil
}

func (fc *faultConn) local(query string) error {
	if strings.HasPrefix(strings.TrimSpace(query), "INSERT INTO") {
		n := fc.c.inserts.Add(1)
		if want := fc.c.failInsertN.Load(); want > 0 && n == want {
			return errLocal
		}
	}
	return nil
}

func (fc *faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := fc.local(query); err != nil {
		return nil, err
	}
	return fc.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

func (fc *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := fc.local(query); err != nil {
		return nil, err
	}
	return fc.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
}

func (fc *faultConn) ResetSession(ctx context.Context) error {
	if r, ok := fc.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

type faultTx struct {
	driver.Tx
	c *faultConnector
}

func (t *faultTx) Commit() error {
	if err := t.Tx.Commit(); err != nil {
		return err
	}
	if t.c.commitLost.Load() {
		return errors.New("injected lost commit acknowledgement")
	}
	return nil
}

// openFault opens a recorded database as the app role through a faultConnector.
func openFault(t *testing.T, f *audittest.Fixture, name string) (*gorm.DB, *faultConnector) {
	t.Helper()
	dsn, err := f.DSN(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	fc := &faultConnector{inner: stdlib.GetConnector(*cfg)}
	pool := sql.OpenDB(fc)
	t.Cleanup(func() { _ = pool.Close() })
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: pool}), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db, fc
}

// migrated returns a recorded database with the whole schema migrated by its owner.
func migrated(t *testing.T) (*audittest.Fixture, string, *gorm.DB) {
	t.Helper()
	f := audittest.New(t)
	// A copy of the package's template, migrated once per test process (audittest.Run in TestMain).
	name := f.CloneTemplate()
	db, err := f.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	return f, name, db
}

func heads(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var rows []string
	if err := db.Raw(`SELECT chain_scope || ':' || seq || ':' || encode(hash, 'hex') FROM public.audit_chain_heads ORDER BY 1`).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return strings.Join(rows, ",")
}

func eventCount(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	if err := db.Raw(`SELECT count(*) FROM public.audit_logs`).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func intact(t *testing.T, f *audittest.Fixture, name, scope string) {
	t.Helper()
	v, err := audittest.Verify(f, name, "public", audittest.App, scope)
	if err != nil || v.Verdict != "intact" {
		t.Fatalf("verify %s: %+v %v", scope, v, err)
	}
}
