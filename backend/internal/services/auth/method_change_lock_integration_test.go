//go:build integration

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Two replicas are two connections to one database: the lock one takes, the other does not get.
func TestMethodChangeLock_HoldsOneUserAcrossConnections(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	one, other := NewMethodChangeLock(db), NewMethodChangeLock(db)
	user := "lock-" + uuid.NewString()

	release, ok, err := one.TryLock(t.Context(), user)
	if err != nil || !ok {
		t.Fatalf("the free lock: ok=%v err=%v", ok, err)
	}
	if _, ok, err := other.TryLock(t.Context(), user); err != nil || ok {
		t.Fatalf("the taken lock: ok=%v err=%v, want it refused", ok, err)
	}
	releaseSomeoneElse, ok, err := other.TryLock(t.Context(), user+"-else")
	if err != nil || !ok {
		t.Fatalf("another user's lock: ok=%v err=%v", ok, err)
	}
	releaseSomeoneElse()

	release()
	again, ok, err := other.TryLock(t.Context(), user)
	if err != nil || !ok {
		t.Fatalf("the released lock: ok=%v err=%v", ok, err)
	}
	again()
}

// onAnswered calls next, when set, once GORM has read a query's answer, which is when it logs it.
type onAnswered struct {
	logger.Interface
	next *func()
}

func (o onAnswered) Trace(context.Context, time.Time, func() (string, int64), error) {
	if *o.next != nil {
		(*o.next)()
	}
}

// One connection throughout, so each step also proves that the one before it gave it back.
func TestMethodChangeLock_BoundsTheAskingAndOutlivesTheRequest(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	// granted runs once the answer to the question for the lock has been read.
	var granted func()
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: onAnswered{logger.Discard, &granted}})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatalf("read the pool: %v", err)
	}
	pool.SetMaxOpenConns(1)
	lock, user := NewMethodChangeLock(db), "lock-"+uuid.NewString()
	// The witness asks on its own connection, so what it is refused the lock has.
	witnessDB, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatalf("open the witness's database: %v", err)
	}
	witness := NewMethodChangeLock(witnessDB)

	takes := func(t *testing.T, ctx context.Context) func() {
		t.Helper()
		release, ok, err := lock.TryLock(ctx, user)
		if err != nil || !ok {
			t.Fatalf("the free lock: ok=%v err=%v", ok, err)
		}
		return release
	}
	refused := func(t *testing.T, ctx context.Context, want error) {
		t.Helper()
		// Giving up ends the asking and waits for it, so nothing runs on into the next step.
		asking, giveUp := context.WithCancel(ctx)
		defer giveUp()
		var release func()
		var ok bool
		var err error
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			release, ok, err = lock.TryLock(asking, user)
		}()
		select {
		case <-answered:
		case <-time.After(2 * time.Second):
			t.Errorf("still asking after 2s, want %v", want)
			giveUp()
			_ = pool.Close()
			<-answered
		}
		if ok {
			release()
		}
		if ok || !errors.Is(err, want) {
			t.Fatalf("ok=%v err=%v, want %v", ok, err, want)
		}
	}

	busy, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatalf("take the only connection: %v", err)
	}
	// A step that fails may have closed the pool, so none runs after it.
	limited := t.Run("its own limit ends the asking", func(t *testing.T) {
		lock.wait = 50 * time.Millisecond
		defer func() { lock.wait = lockWait }()
		refused(t, t.Context(), context.DeadlineExceeded)
	})
	limited = limited && t.Run("the request ends the asking", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)
		refused(t, ctx, context.Canceled)
	})
	_ = busy.Close()
	if !limited {
		return
	}

	if !t.Run("a request that ended as the lock was granted does not get it", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		granted = func() {
			release, free, err := witness.TryLock(t.Context(), user)
			if free {
				release()
			}
			if free || err != nil {
				t.Errorf("the lock was not granted: free=%v err=%v", free, err)
				return
			}
			cancel()
		}
		defer func() { granted = nil }()
		refused(t, ctx, context.Canceled)
	}) {
		return
	}
	t.Run("the lock taken outlives the request", func(t *testing.T) {
		request, gone := context.WithCancel(t.Context())
		release := takes(t, request)
		gone()
		pool.SetMaxOpenConns(2)
		second, ok, err := lock.TryLock(t.Context(), user)
		if ok {
			second()
		}
		if err != nil || ok {
			t.Errorf("ok=%v err=%v, want it still taken", ok, err)
		}
		pool.SetMaxOpenConns(1)
		release()
	})
	takes(t, t.Context())()
}
