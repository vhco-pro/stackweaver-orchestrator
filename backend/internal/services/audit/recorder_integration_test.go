// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package audit_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"gorm.io/gorm"
)

func ev(org *uuid.UUID, action string) coreaudit.Event {
	return coreaudit.Event{Action: action, ResourceType: "test", Category: coreaudit.CategoryResource, OrganizationID: org}
}

func outcome(org *uuid.UUID, inv uuid.UUID) coreaudit.Event {
	e := ev(org, "outcome")
	e.Phase = coreaudit.PhaseOutcome
	e.InvocationID = &inv
	return e
}

func bizTable(t *testing.T, f *audittest.Fixture, name string) {
	t.Helper()
	if err := f.Exec(name, audittest.App, `CREATE TABLE IF NOT EXISTS public.biz (id int)`); err != nil {
		t.Fatal(err)
	}
}

func bizCount(t *testing.T, db *gorm.DB) int64 {
	t.Helper()
	var n int64
	db.Raw(`SELECT count(*) FROM public.biz`).Scan(&n)
	return n
}

// holdChainLock takes the chain lock of scope in a session of its own until release is called.
func holdChainLock(t *testing.T, f *audittest.Fixture, name, scope string) (release func()) {
	t.Helper()
	db, err := f.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1, hashtext($2))`, 1635083370, scope); err != nil {
		t.Fatal(err)
	}
	return func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1, hashtext($2))`, 1635083370, scope)
		_ = conn.Close()
	}
}

// TestRecorderTransactions proves AC-03: the recorder's standalone and in-transaction contracts.
func TestRecorderTransactions(t *testing.T) {
	f, name, db := migrated(t)
	bizTable(t, f, name)
	rec := svcaudit.New(db)
	org := uuid.New()

	t.Run("WithTx commits and rolls back with the transaction", func(t *testing.T) {
		before := heads(t, db)
		if err := db.Transaction(func(tx *gorm.DB) error {
			return rec.WithTx(tx).Record(context.Background(), ev(&org, "committed"))
		}); err != nil {
			t.Fatal(err)
		}
		after := heads(t, db)
		if after == before {
			t.Fatal("the committed event did not advance the head")
		}
		_ = db.Transaction(func(tx *gorm.DB) error {
			if err := rec.WithTx(tx).Record(context.Background(), ev(&org, "rolled back")); err != nil {
				t.Fatal(err)
			}
			return errors.New("roll back")
		})
		if heads(t, db) != after {
			t.Fatal("a rolled-back event changed the head")
		}
		var n int64
		db.Raw(`SELECT count(*) FROM public.audit_logs WHERE action = 'rolled back'`).Scan(&n)
		if n != 0 {
			t.Fatal("the rolled-back event is stored")
		}
	})

	t.Run("a cancelled transaction context keeps neither the change nor the event", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		before, events := bizCount(t, db), eventCount(t, db)
		_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(`INSERT INTO public.biz VALUES (1)`).Error; err != nil {
				return err
			}
			if err := rec.WithTx(tx).Record(ctx, ev(&org, "cancelled")); err != nil {
				return err
			}
			cancel()
			return nil
		})
		if bizCount(t, db) != before || eventCount(t, db) != events {
			t.Fatal("a cancelled transaction left its change or event")
		}
	})

	t.Run("a standalone Record with a cancelled context stores its event", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := rec.Record(ctx, ev(&org, "after cancel")); err != nil {
			t.Fatalf("Record: %v", err)
		}
		var n int64
		db.Raw(`SELECT count(*) FROM public.audit_logs WHERE action = 'after cancel'`).Scan(&n)
		if n != 1 {
			t.Fatal("the event was not stored")
		}
	})

	t.Run("a duplicate invocation outcome", func(t *testing.T) {
		inv := uuid.New()
		if err := rec.Record(context.Background(), outcome(&org, inv)); err != nil {
			t.Fatal(err)
		}
		if err := rec.Record(context.Background(), outcome(&org, inv)); !errors.Is(err, coreaudit.ErrDuplicate) {
			t.Fatalf("want ErrDuplicate, got %v", err)
		}
	})

	t.Run("a plain RecordAll whose second event fails leaves nothing", func(t *testing.T) {
		inv := uuid.New()
		if err := rec.Record(context.Background(), outcome(&org, inv)); err != nil {
			t.Fatal(err)
		}
		log := &statementLog{}
		logged := svcaudit.New(db.Session(&gorm.Session{Logger: log}))
		before, events := heads(t, db), eventCount(t, db)
		err := logged.RecordAll(context.Background(), []coreaudit.Event{ev(&org, "first"), outcome(&org, inv)})
		if !errors.Is(err, coreaudit.ErrDuplicate) {
			t.Fatalf("want ErrDuplicate, got %v", err)
		}
		if ins := log.inserts(); len(ins) != 2 {
			t.Fatalf("want the first insert to run before the duplicate, got %d inserts", len(ins))
		}
		if heads(t, db) != before || eventCount(t, db) != events {
			t.Fatal("the failed batch left rows or moved a head")
		}
		intact(t, f, name, coreaudit.ChainScope(&org))
	})

	t.Run("opposite caller orders never deadlock", func(t *testing.T) {
		a, b := uuid.New(), uuid.New()
		shared := collidingScopes(t, db)
		var reversedText [2]uuid.UUID
		reversedText = keyOrderDiffersFromText(t, db)
		cases := map[string][2][]*uuid.UUID{
			"distinct keys":            {{&a, &b}, {&b, &a}},
			"shared key":               {{&shared[0], &shared[1]}, {&shared[1], &shared[0]}},
			"key order not text order": {{&reversedText[0], &a}, {&b, &reversedText[1], &reversedText[0]}},
		}
		for label, orders := range cases {
			t.Run(label, func(t *testing.T) {
				var wg sync.WaitGroup
				errs := make(chan error, 200)
				for i := 0; i < 100; i++ {
					for _, order := range orders {
						wg.Add(1)
						go func() {
							defer wg.Done()
							var batch []coreaudit.Event
							for _, o := range order {
								batch = append(batch, ev(o, "concurrent"))
							}
							errs <- recordRetryingLockTimeouts(db, rec, batch)
						}()
					}
				}
				wg.Wait()
				close(errs)
				for err := range errs {
					if err != nil {
						t.Fatalf("a transaction failed: %v", err)
					}
				}
			})
		}
		var order []string
		restore := svcaudit.SetTestHooks(svcaudit.TestHooks{OnInsert: func(scope string) { order = append(order, scope) }})
		if err := db.Transaction(func(tx *gorm.DB) error {
			return rec.WithTx(tx).RecordAll(context.Background(), []coreaudit.Event{ev(&b, "x"), ev(&a, "y"), ev(&reversedText[1], "z"), ev(&reversedText[0], "w")})
		}); err != nil {
			t.Fatal(err)
		}
		restore()
		assertKeyOrder(t, db, order)
	})

	t.Run("a batch that advanced one head waits on another chain's uncommitted invocation", func(t *testing.T) {
		chainB, chainC := keyOrderedPair(t, db)
		chainA := uuid.New()
		inv := uuid.New()
		holder := db.Begin()
		if err := rec.WithTx(holder).Record(context.Background(), outcome(&chainA, inv)); err != nil {
			t.Fatal(err)
		}
		before := heads(t, db)
		advanced := make(chan string, 1)
		restore := svcaudit.SetTestHooks(svcaudit.TestHooks{BetweenInserts: func(tx *gorm.DB) {
			var h string
			tx.Raw(`SELECT seq::text FROM public.audit_chain_heads WHERE chain_scope = ?`, coreaudit.ChainScope(&chainC)).Scan(&h)
			advanced <- h
		}})
		defer restore()
		done := make(chan error, 1)
		go func() {
			done <- db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec(`INSERT INTO public.biz VALUES (2)`).Error; err != nil {
					return err
				}
				return rec.WithTx(tx).RecordAll(context.Background(), []coreaudit.Event{outcome(&chainB, inv), ev(&chainC, "c")})
			})
		}()
		if h := <-advanced; h == "" {
			t.Fatal("chain C's head did not advance inside the transaction before the second insert")
		}
		waitLock(t, db, `SELECT count(*) FROM pg_locks WHERE locktype = 'transactionid' AND NOT granted`)
		if err := holder.Commit().Error; err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, coreaudit.ErrDuplicate) {
			t.Fatalf("want ErrDuplicate, got %v", err)
		}
		var biz int64
		db.Raw(`SELECT count(*) FROM public.biz WHERE id = 2`).Scan(&biz)
		if biz != 0 || headOf(t, db, coreaudit.ChainScope(&chainC)) != headIn(before, coreaudit.ChainScope(&chainC)) {
			t.Fatal("the rolled-back batch left its change or moved chain C's head")
		}
	})

	t.Run("an insert blocked on a held chain lock times out", func(t *testing.T) {
		blocked := uuid.New()
		release := holdChainLock(t, f, name, coreaudit.ChainScope(&blocked))
		defer release()
		start := time.Now()
		err := db.Transaction(func(tx *gorm.DB) error {
			return rec.WithTx(tx.WithContext(context.Background())).Record(context.Background(), ev(&blocked, "blocked"))
		})
		took := time.Since(start)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("want SQLSTATE 55P03, got %v", err)
		}
		if took < 4500*time.Millisecond || took > 7*time.Second {
			t.Fatalf("the lock timeout took %s, want between 4.5 and 7 seconds", took)
		}
	})

	t.Run("WithTx with nil or a pool handle", func(t *testing.T) {
		before, events := heads(t, db), eventCount(t, db)
		for _, h := range []*gorm.DB{nil, db} {
			if err := rec.WithTx(h).Record(context.Background(), ev(&org, "x")); !errors.Is(err, coreaudit.ErrNoTransaction) {
				t.Fatalf("want ErrNoTransaction, got %v", err)
			}
			for _, batch := range [][]coreaudit.Event{nil, {}} {
				if err := rec.WithTx(h).RecordAll(context.Background(), batch); !errors.Is(err, coreaudit.ErrNoTransaction) {
					t.Fatalf("empty batch: want ErrNoTransaction, got %v", err)
				}
			}
		}
		if heads(t, db) != before || eventCount(t, db) != events {
			t.Fatal("a refused call wrote something")
		}
	})

	t.Run("empty batches send no SQL", func(t *testing.T) {
		before := heads(t, db)
		log := &statementLog{}
		logged := svcaudit.New(db.Session(&gorm.Session{Logger: log}))
		for _, batch := range [][]coreaudit.Event{nil, {}} {
			if err := logged.RecordAll(context.Background(), batch); err != nil {
				t.Fatal(err)
			}
		}
		if s := log.all(); len(s) != 0 {
			t.Fatalf("an empty standalone batch sent SQL: %q", s)
		}
		tx := db.Session(&gorm.Session{Logger: log}).Begin()
		n := len(log.all())
		for _, batch := range [][]coreaudit.Event{nil, {}} {
			if err := logged.WithTx(tx).RecordAll(context.Background(), batch); err != nil {
				t.Fatal(err)
			}
		}
		if len(log.all()) != n {
			t.Fatalf("an empty batch through WithTx sent SQL: %q", log.all()[n:])
		}
		tx.Rollback()
		if heads(t, db) != before {
			t.Fatal("an empty batch moved a head")
		}
	})

	t.Run("a finished transaction", func(t *testing.T) {
		for _, finish := range []string{"commit", "rollback"} {
			events := eventCount(t, db)
			tx := db.Begin()
			tx.Exec(`INSERT INTO public.biz VALUES (3)`)
			if finish == "commit" {
				tx.Commit()
			} else {
				tx.Rollback()
			}
			if err := rec.WithTx(tx).Record(context.Background(), ev(&org, "late")); !errors.Is(err, sql.ErrTxDone) {
				t.Fatalf("%s: want sql.ErrTxDone, got %v", finish, err)
			}
			bad := ev(&org, "bad")
			bad.Details = map[string]any{"x": math.Inf(1)}
			if err := rec.WithTx(tx).Record(context.Background(), bad); err == nil || errors.Is(err, sql.ErrTxDone) {
				t.Fatalf("%s: want the encoding error, got %v", finish, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := rec.WithTx(tx).Record(ctx, ev(&org, "late")); !errors.Is(err, context.Canceled) {
				t.Fatalf("%s: want context.Canceled, got %v", finish, err)
			}
			if eventCount(t, db) != events {
				t.Fatalf("%s: an event was added", finish)
			}
		}
		var biz int64
		db.Raw(`SELECT count(*) FROM public.biz WHERE id = 3`).Scan(&biz)
		if biz != 1 {
			t.Fatal("the committed business change is not there")
		}
	})

	t.Run("isolation and encoding refusals before any insert", func(t *testing.T) {
		before, events := heads(t, db), eventCount(t, db)
		for _, level := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable} {
			tx := db.Begin(&sql.TxOptions{Isolation: level})
			tx.Exec(`INSERT INTO public.biz VALUES (4)`)
			if err := rec.WithTx(tx).Record(context.Background(), ev(&org, "iso")); !errors.Is(err, coreaudit.ErrIsolation) {
				t.Fatalf("%v: want ErrIsolation, got %v", level, err)
			}
			tx.Rollback()
		}
		log := &statementLog{}
		tx := db.Session(&gorm.Session{Logger: log}).Begin()
		tx.Exec(`INSERT INTO public.biz VALUES (4)`)
		n := len(log.all())
		bad := ev(&org, "bad")
		bad.Details = map[string]any{"x": make(chan int)}
		if err := rec.WithTx(tx).Record(context.Background(), bad); err == nil {
			t.Fatal("want a local encoding error")
		}
		if len(log.all()) != n {
			t.Fatalf("the encoding error sent SQL: %q", log.all()[n:])
		}
		tx.Rollback()
		var biz int64
		db.Raw(`SELECT count(*) FROM public.biz WHERE id = 4`).Scan(&biz)
		if biz != 0 || heads(t, db) != before || eventCount(t, db) != events {
			t.Fatal("a refused call left something")
		}
	})

	t.Run("a second insert that fails locally", func(t *testing.T) {
		fdb, fc := openFault(t, f, name)
		frec := svcaudit.New(fdb)
		local := uuid.New()
		before := heads(t, db)
		tx := fdb.Begin()
		fc.inserts.Store(0)
		fc.failInsertN.Store(2)
		err := frec.WithTx(tx).RecordAll(context.Background(), []coreaudit.Event{ev(&local, "one"), ev(&local, "two")})
		fc.failInsertN.Store(0)
		if !errors.Is(err, errLocal) {
			t.Fatalf("want the local error, got %v", err)
		}
		var inside int64
		tx.Raw(`SELECT count(*) FROM public.audit_logs WHERE chain_scope = ?`, coreaudit.ChainScope(&local)).Scan(&inside)
		var head int64
		tx.Raw(`SELECT seq FROM public.audit_chain_heads WHERE chain_scope = ?`, coreaudit.ChainScope(&local)).Scan(&head)
		if inside != 1 || head != 1 {
			t.Fatalf("inside the transaction: %d events, head %d; want the first event and its head pending", inside, head)
		}
		tx.Rollback()
		if heads(t, db) != before {
			t.Fatal("the rollback left the head advanced")
		}
	})

	t.Run("a lost commit acknowledgement", func(t *testing.T) {
		fdb, fc := openFault(t, f, name)
		frec := svcaudit.New(fdb)
		lost := uuid.New()
		fc.commitLost.Store(true)
		err := frec.Record(context.Background(), ev(&lost, "lost ack"))
		fc.commitLost.Store(false)
		if !errors.Is(err, coreaudit.ErrCommitUnknown) {
			t.Fatalf("want ErrCommitUnknown, got %v", err)
		}
		var n int64
		db.Raw(`SELECT count(*) FROM public.audit_logs WHERE action = 'lost ack'`).Scan(&n)
		if n != 1 {
			t.Fatalf("the event is stored %d times, want once", n)
		}
	})

	t.Run("a commit rejected before the driver", func(t *testing.T) {
		gone := uuid.New()
		restore := svcaudit.SetTestHooks(svcaudit.TestHooks{BeforeCommit: func(cancel context.CancelFunc) { cancel() }})
		err := rec.Record(context.Background(), ev(&gone, "rejected commit"))
		restore()
		if !errors.Is(err, coreaudit.ErrCommitUnknown) {
			t.Fatalf("want ErrCommitUnknown, got %v", err)
		}
		var n int64
		db.Raw(`SELECT count(*) FROM public.audit_logs WHERE action = 'rejected commit'`).Scan(&n)
		if n != 0 {
			t.Fatal("the event is stored")
		}
	})

	t.Run("a caller deadline interrupts a statement waiting on a chain lock", func(t *testing.T) {
		waiting := uuid.New()
		release := holdChainLock(t, f, name, coreaudit.ChainScope(&waiting))
		defer release()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			return rec.WithTx(tx).Record(ctx, ev(&waiting, "deadline"))
		}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		took := time.Since(start)
		if err == nil || took < 2*time.Second || took > 4*time.Second {
			t.Fatalf("want a failure between 2 and 4 seconds, got %v after %s", err, took)
		}
	})

	t.Run("a timed-out transaction retried after rollback", func(t *testing.T) {
		retry := uuid.New()
		release := holdChainLock(t, f, name, coreaudit.ChainScope(&retry))
		run := func() error {
			return db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec(`INSERT INTO public.biz VALUES (5)`).Error; err != nil {
					return err
				}
				return rec.WithTx(tx).RecordAll(context.Background(), []coreaudit.Event{ev(&retry, "retried")})
			}, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		}
		if err := run(); err == nil {
			t.Fatal("want a lock timeout")
		}
		release()
		if err := run(); err != nil {
			t.Fatalf("retry: %v", err)
		}
		var biz int64
		db.Raw(`SELECT count(*) FROM public.biz WHERE id = 5`).Scan(&biz)
		if biz != 1 {
			t.Fatal("the retried change is not there")
		}
		intact(t, f, name, coreaudit.ChainScope(&retry))
	})
}

// collidingScopes returns two organizations whose chain scopes share a hashtext key.
func collidingScopes(t *testing.T, db *gorm.DB) [2]uuid.UUID {
	t.Helper()
	var rows []struct{ A, B string }
	if err := db.Raw(`WITH c AS (SELECT gen_random_uuid() AS id FROM generate_series(1, 300000))
		SELECT (array_agg(id::text))[1] AS a, (array_agg(id::text))[2] AS b
		FROM c GROUP BY hashtext('org:' || id::text) HAVING count(*) > 1 LIMIT 1`).Scan(&rows).Error; err != nil || len(rows) == 0 {
		t.Fatalf("no hashtext collision found among 300000 scopes (%v)", err)
	}
	return [2]uuid.UUID{uuid.MustParse(rows[0].A), uuid.MustParse(rows[0].B)}
}

// keyOrderDiffersFromText returns two organizations whose lock-key order is the reverse of their
// scope text order.
func keyOrderDiffersFromText(t *testing.T, db *gorm.DB) [2]uuid.UUID {
	t.Helper()
	for i := 0; i < 100; i++ {
		a, b := uuid.New(), uuid.New()
		var ka, kb int32
		db.Raw(`SELECT hashtext(?)`, coreaudit.ChainScope(&a)).Scan(&ka)
		db.Raw(`SELECT hashtext(?)`, coreaudit.ChainScope(&b)).Scan(&kb)
		if (ka < kb) != (coreaudit.ChainScope(&a) < coreaudit.ChainScope(&b)) {
			return [2]uuid.UUID{a, b}
		}
	}
	t.Fatal("no pair found")
	return [2]uuid.UUID{}
}

// keyOrderedPair returns chains B and C whose keys put C before B in the production sort.
func keyOrderedPair(t *testing.T, db *gorm.DB) (uuid.UUID, uuid.UUID) {
	t.Helper()
	for {
		b, c := uuid.New(), uuid.New()
		var kb, kc int32
		db.Raw(`SELECT hashtext(?)`, coreaudit.ChainScope(&b)).Scan(&kb)
		db.Raw(`SELECT hashtext(?)`, coreaudit.ChainScope(&c)).Scan(&kc)
		if kc < kb {
			return b, c
		}
	}
}

// assertKeyOrder checks that the inserts ran in ascending lock-key order.
func assertKeyOrder(t *testing.T, db *gorm.DB, scopes []string) {
	t.Helper()
	var keys []int32
	for _, s := range scopes {
		var k int32
		db.Raw(`SELECT hashtext(?)`, s).Scan(&k)
		keys = append(keys, k)
	}
	if len(keys) < 2 || !sort.SliceIsSorted(keys, func(i, j int) bool { return keys[i] < keys[j] }) {
		t.Fatalf("the inserts did not run in key order: %v", keys)
	}
}

func waitLock(t *testing.T, db *gorm.DB, query string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var n int64
		db.Raw(query).Scan(&n)
		if n > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", query)
}

func headOf(t *testing.T, db *gorm.DB, scope string) string {
	t.Helper()
	var h string
	db.Raw(`SELECT coalesce((SELECT seq || ':' || encode(hash, 'hex') FROM public.audit_chain_heads WHERE chain_scope = ?), '')`, scope).Scan(&h)
	return h
}

func headIn(all, scope string) string {
	for _, h := range strings.Split(all, ",") {
		if strings.HasPrefix(h, scope+":") {
			return strings.TrimPrefix(h, scope+":")
		}
	}
	return ""
}

// lockTimeoutAttempts bounds how often recordRetryingLockTimeouts runs a transaction.
const lockTimeoutAttempts = 5

// recordRetryingLockTimeouts records batch in its own transaction, as a caller does after a lock
// timeout (D2: the caller rolls back and may retry). Only SQLSTATE 55P03 is retried, at most
// lockTimeoutAttempts times in all; a deadlock (40P01) or any other error returns at once, and the
// last lock timeout is returned once the attempts run out.
func recordRetryingLockTimeouts(db *gorm.DB, rec *svcaudit.Recorder, batch []coreaudit.Event) error {
	var err error
	for range lockTimeoutAttempts {
		err = db.Transaction(func(tx *gorm.DB) error {
			return rec.WithTx(tx).RecordAll(context.Background(), batch)
		})
		var pgErr *pgconn.PgError
		if err == nil || !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			return err
		}
	}
	return fmt.Errorf("still timing out on a lock after %d attempts: %w", lockTimeoutAttempts, err)
}
