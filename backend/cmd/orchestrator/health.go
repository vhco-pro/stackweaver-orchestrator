// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/health"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
)

func healthAddress() (string, int, error) {
	host := os.Getenv("ORCHESTRATOR_HEALTH_HOST")
	port, err := strconv.Atoi(getEnv("ORCHESTRATOR_HEALTH_PORT", "9090"))
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("ORCHESTRATOR_HEALTH_PORT must be a port from 1 to 65535")
	}
	return host, port, nil
}

func healthcheck(ctx context.Context) int {
	host, port, err := healthAddress()
	if err == nil {
		var addr string
		addr, err = health.ResolveProbeAddr(host, port)
		if err == nil {
			return health.RunHealthcheck(ctx, health.ProbeURLForPath(addr, "/livez"), os.Stderr)
		}
	}
	_, _ = fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
	return 1
}

func orchestratorDuration(key string, fallback, minimum time.Duration) (time.Duration, error) {
	raw, set := os.LookupEnv(key)
	if !set {
		return fallback, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < minimum {
		return 0, fmt.Errorf("%s must be a duration of at least %s", key, minimum)
	}
	return duration, nil
}

// databaseProbe is assigned before the watchdog enters Running, the first state that reads it.
// A process whose encryption key lease ended is not ready, whatever the database answers.
type databaseProbe struct {
	db         *sql.DB
	checkLease func() error
}

func (p *databaseProbe) PingContext(ctx context.Context) error {
	if p.checkLease != nil {
		if err := p.checkLease(); err != nil {
			return err
		}
	}
	return p.db.PingContext(ctx)
}

// startupContext enforces the shared connection budget even while the connecting goroutine is blocked.
func startupContext(parent context.Context, timeout time.Duration, dependency func() string) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	var once sync.Once
	exit := func() {
		once.Do(func() {
			if errors.Is(ctx.Err(), context.Canceled) {
				os.Exit(0)
			}
			line := fmt.Sprintf("orchestrator: start timeout of %s reached while waiting for %s; exiting", timeout, dependency())
			watchdog.DeadlineExit(1, line, func(line string) { _, _ = fmt.Fprintln(os.Stderr, line) }, os.Exit)
		})
	}
	stopExit := context.AfterFunc(ctx, exit)
	return ctx, func() {
		stopExit()
		if ctx.Err() != nil {
			exit()
		}
		cancel()
	}
}
