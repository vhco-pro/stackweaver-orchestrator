// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Helpers for the update race tests of the column-scoped Ansible updates (#1330, #1322): a holder
// transaction that changes a row and keeps it locked, a request started behind it, and a recorder of
// the SQL an update sends.

//go:build integration

package ansible

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// rowHolder is an open transaction that holds one row FOR UPDATE after changing it.
type rowHolder struct {
	tx  *gorm.DB
	pid int
}

// holdRow locks the row of table whose id is id, applies set (an UPDATE ... SET clause body, such
// as "retention_days = 0"), and keeps the transaction open until commitBehind.
func holdRow(t *testing.T, db *gorm.DB, table string, id any, set string, args ...any) *rowHolder {
	t.Helper()
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("opening the holder transaction: %v", tx.Error)
	}
	t.Cleanup(func() { tx.Rollback() })
	if err := tx.Exec("SELECT 1 FROM "+table+" WHERE id = ? FOR UPDATE", id).Error; err != nil {
		t.Fatalf("locking %s %v: %v", table, id, err)
	}
	if set != "" {
		if err := tx.Exec("UPDATE "+table+" SET "+set+" WHERE id = ?", append(args, id)...).Error; err != nil {
			t.Fatalf("changing %s %v in the holder: %v", table, id, err)
		}
	}
	return &rowHolder{tx: tx, pid: dbtest.BackendPID(t, tx)}
}

// commitBehind waits until a backend is blocked by the holder, commits the holder, and waits for
// the request to finish.
func (h *rowHolder) commitBehind(t *testing.T, db *gorm.DB, done <-chan struct{}) {
	t.Helper()
	dbtest.WaitUntilBlocked(t, db, h.pid, done)
	if err := h.tx.Commit().Error; err != nil {
		t.Fatalf("committing the holder: %v", err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the request did not finish after the holder committed")
	}
}

// inBackground runs fn in a goroutine; the channel closes when it returns.
func inBackground(fn func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	return done
}

// sqlRecorder is a GORM logger that keeps every statement it is shown.
type sqlRecorder struct {
	mu   sync.Mutex
	sqls []string
}

func (r *sqlRecorder) LogMode(logger.LogLevel) logger.Interface { return r }
func (r *sqlRecorder) Info(context.Context, string, ...any)     {}
func (r *sqlRecorder) Warn(context.Context, string, ...any)     {}
func (r *sqlRecorder) Error(context.Context, string, ...any)    {}
func (r *sqlRecorder) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	r.mu.Lock()
	r.sqls = append(r.sqls, sql)
	r.mu.Unlock()
}

// recordSQL makes db's logger record statements until the test ends.
func recordSQL(t *testing.T, db *gorm.DB) *sqlRecorder {
	t.Helper()
	rec := &sqlRecorder{}
	previous := db.Config.Logger
	db.Config.Logger = rec
	t.Cleanup(func() { db.Config.Logger = previous })
	return rec
}

var setColumn = regexp.MustCompile(`"(\w+)"=`)

// updatedColumns is the sorted column list of every UPDATE of table the recorder saw, one entry
// per statement.
func (r *sqlRecorder) updatedColumns(table string) [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out [][]string
	prefix := `UPDATE "` + table + `" SET `
	for _, sql := range r.sqls {
		if !strings.HasPrefix(sql, prefix) {
			continue
		}
		set := sql[len(prefix):]
		if i := strings.Index(set, " WHERE "); i >= 0 {
			set = set[:i]
		}
		var cols []string
		for _, m := range setColumn.FindAllStringSubmatch(set, -1) {
			cols = append(cols, m[1])
		}
		sort.Strings(cols)
		out = append(out, cols)
	}
	return out
}

// readsAfterWrite counts the reads of table that run outside a transaction after an UPDATE of it,
// until the test ends. A handler that answers from the row its write transaction read back makes
// none; one that reloads the row after commit makes one (R-4 F-08).
type readsAfterWrite struct {
	mu      sync.Mutex
	written bool
	reads   int
}

func (r *readsAfterWrite) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads
}

// reset starts counting again for the next request.
func (r *readsAfterWrite) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.written, r.reads = false, 0
}

func watchReadsAfterWrite(t *testing.T, db *gorm.DB, table string) *readsAfterWrite {
	t.Helper()
	w := &readsAfterWrite{}
	name := "test:reads-after-write:" + table
	inTx := func(tx *gorm.DB) bool {
		_, ok := tx.Statement.ConnPool.(interface{ Commit() error })
		return ok
	}
	if err := db.Callback().Update().After("gorm:update").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == table {
			w.mu.Lock()
			w.written = true
			w.mu.Unlock()
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Query().Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == table && !inTx(tx) {
			w.mu.Lock()
			if w.written {
				w.reads++
			}
			w.mu.Unlock()
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Callback().Update().Remove(name)
		_ = db.Callback().Query().Remove(name)
	})
	return w
}
