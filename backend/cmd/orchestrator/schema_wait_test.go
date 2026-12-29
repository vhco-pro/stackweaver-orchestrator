// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
)

// On an upgrade the orchestrator can start before the API has migrated the database. It waits,
// saying what is missing, and its start-time sweeps run only once the schema is this release's.
func TestWaitForSchema_WaitsUntilTheMigrationHasRun(t *testing.T) {
	calls := 0
	check := func(context.Context) ([]string, error) {
		calls++
		switch calls {
		case 1:
			return nil, errors.New("connection refused")
		case 2:
			return []string{"agent_pools.kind", "work_items"}, nil
		}
		return nil, nil
	}
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	if err := waitForSchema(context.Background(), check, schemaWaitTiming{interval: time.Millisecond, checkTimeout: time.Second, failureWindow: time.Minute}, logf); err != nil {
		t.Fatalf("waitForSchema: %v", err)
	}
	if calls != 3 {
		t.Fatalf("checked %d times, want 3", calls)
	}
	joined := strings.Join(logs, "\n")
	for _, want := range []string{"connection refused", "agent_pools.kind"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the wait did not log %q: %s", want, joined)
		}
	}
}

// A schema that is already this release's costs one check and no wait.
func TestWaitForSchema_ReadySchemaReturnsAtOnce(t *testing.T) {
	calls := 0
	if err := waitForSchema(context.Background(), func(context.Context) ([]string, error) { calls++; return nil, nil }, schemaWaitTiming{interval: time.Hour, checkTimeout: time.Second, failureWindow: time.Minute}, func(string, ...any) {}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("checked %d times, want 1", calls)
	}
}

// A stop signal ends the wait, so an orchestrator waiting on a stuck migration still shuts down.
func TestWaitForSchema_StopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	err := waitForSchema(ctx, func(context.Context) ([]string, error) { return []string{"work_items"}, nil }, schemaWaitTiming{interval: 5 * time.Millisecond, checkTimeout: time.Second, failureWindow: time.Minute}, func(string, ...any) {})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// TestWaitForSchemaEndsOnANewerVersion (#1119, AC-13): a newer published or in-progress version ends
// the wait with the refusal instead of waiting forever; an older one keeps waiting.
func TestWaitForSchemaEndsOnANewerVersion(t *testing.T) {
	calls := 0
	check := func(context.Context) ([]string, error) {
		calls++
		if calls < 3 {
			return []string{"schema version 1 (recorded 0)"}, nil
		}
		return nil, schema.CheckVersion(1, 1, 2)
	}
	err := waitForSchema(context.Background(), check, schemaWaitTiming{interval: time.Millisecond, checkTimeout: time.Second, failureWindow: time.Minute}, func(string, ...any) {})
	var newer *schema.NewerVersionError
	if !errors.As(err, &newer) || newer.Database != 2 || newer.Binary != 1 {
		t.Fatalf("waitForSchema = %v, want the refusal for version 2 over 1", err)
	}
	if calls != 3 {
		t.Fatalf("checked %d times, want 3", calls)
	}
}

func TestWaitForSchemaUsesProductionDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		var firstCheck time.Duration
		check := func(ctx context.Context) ([]string, error) {
			<-ctx.Done()
			if firstCheck == 0 {
				firstCheck = time.Since(started)
			}
			return nil, ctx.Err()
		}
		err := waitForSchema(t.Context(), check, defaultSchemaWaitTiming, func(string, ...any) {})
		if firstCheck != 10*time.Second {
			t.Errorf("first check took %s, want 10s", firstCheck)
		}
		if elapsed := time.Since(started); elapsed != 2*time.Minute || !errors.Is(err, errSchemaWaitTimeout) {
			t.Errorf("wait ended after %s with %v, want the 2m failure window", elapsed, err)
		}
	})
}
