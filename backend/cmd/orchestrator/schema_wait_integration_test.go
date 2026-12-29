// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

type schemaPoll struct {
	at      time.Time
	waiting bool
}

type schemaChildLog struct {
	output  bytes.Buffer
	pending []byte
	polls   chan schemaPoll
}

func (l *schemaChildLog) Write(p []byte) (int, error) {
	l.pending = append(l.pending, p...)
	for {
		line, rest, complete := bytes.Cut(l.pending, []byte("\n"))
		if !complete {
			break
		}
		l.pending = rest
		waiting := bytes.Contains(line, []byte("Waiting for the API to migrate the database"))
		if waiting || bytes.Contains(line, []byte("Waiting for the database schema:")) {
			l.polls <- schemaPoll{at: time.Now(), waiting: waiting}
		}
	}
	return l.output.Write(p)
}

func schemaChildEnv(t *testing.T) (map[string]string, string) {
	t.Helper()
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || dsn.Hostname() == "" || dsn.User == nil || dsn.Path == "" {
		t.Fatal("TEST_DATABASE_URL must name the test PostgreSQL database")
	}
	port := dsn.Port()
	if port == "" {
		port = "5432"
	}
	addr, control := startFaultProxy(t, "pass", net.JoinHostPort(dsn.Hostname(), port))
	vars := startTestEnv(t)
	putAddress(t, vars, "DATABASE", addr)
	putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
	password, _ := dsn.User.Password()
	vars["DATABASE_USER"] = dsn.User.Username()
	vars["DATABASE_PASSWORD"] = password
	vars["DATABASE_NAME"] = strings.TrimPrefix(dsn.Path, "/")
	vars["DATABASE_SSLMODE"] = "disable" // The proxy needs to see the schema check statement.
	vars["DATABASE_SCHEMA"] = "orchestrator_schema_wait_missing"
	vars["ENCRYPTION_KEY"] = strings.Repeat("12", 32) // fixture key for a child that writes no data
	return vars, control
}

func setFaultMode(t *testing.T, control, mode string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, control, strings.NewReader(mode))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("switching fault proxy to %s: %v", mode, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != mode {
		t.Fatalf("switching fault proxy to %s: HTTP %d, %s, %v", mode, resp.StatusCode, body, err)
	}
}

func waitForSchemaPoll(t *testing.T, polls <-chan schemaPoll, done <-chan struct{}, waiting bool, timeout time.Duration) schemaPoll {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case poll := <-polls:
			if poll.waiting == waiting {
				return poll
			}
		case <-done:
			t.Fatal("orchestrator exited during the schema wait")
		case <-timer.C:
			t.Fatalf("schema check did not report waiting=%v within %s", waiting, timeout)
		}
	}
}

func TestOrchestratorSchemaWaitFaultProxy(t *testing.T) {
	for _, name := range []string{"not ready", "stalled check", "success resets window"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vars, control := schemaChildEnv(t)
			vars[shortSchemaWaitEnv] = "1"
			ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
			log := &schemaChildLog{polls: make(chan schemaPoll, 1024)}
			cmd := mainCommand(ctx, isolatedEnv(vars))
			cmd.Stdout, cmd.Stderr = log, log
			if err := cmd.Start(); err != nil {
				cancel()
				t.Fatal(err)
			}
			done := make(chan struct{})
			var exitErr error
			var exitedAt time.Time
			go func() {
				exitErr = cmd.Wait()
				exitedAt = time.Now()
				close(done)
			}()
			t.Cleanup(func() {
				cancel()
				<-done
				if t.Failed() {
					t.Logf("orchestrator output:\n%s", &log.output)
				}
			})

			waitForSchemaPoll(t, log.polls, done, true, 5*time.Second)
			base := "http://127.0.0.1:" + vars["ORCHESTRATOR_HEALTH_PORT"]
			waitForEndpoint(t, base+"/livez", http.StatusOK)
			waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
			if name == "not ready" {
				// All timers in the child run at one tenth of the production intervals.
				// Observe successful checks and both probe states throughout ten scaled minutes.
				until := time.Now().Add(time.Minute)
				for time.Now().Before(until) {
					waitForSchemaPoll(t, log.polls, done, true, 3*time.Second)
					waitForEndpoint(t, base+"/livez", http.StatusOK)
					waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
				}
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("stopping the waiting orchestrator: %v", err)
				}
				<-done
				if exitErr != nil {
					t.Fatalf("stopping the waiting orchestrator: %v", exitErr)
				}
				return
			}

			setFaultMode(t, control, "stall-after-ready")
			stalledAt := time.Now()
			first := waitForSchemaPoll(t, log.polls, done, false, 3*time.Second)
			if elapsed := first.at.Sub(stalledAt); elapsed < 900*time.Millisecond || elapsed > 2*time.Second {
				t.Fatalf("the real check returned after %s, want the 1s check deadline", elapsed)
			}
			if name == "success resets window" {
				select {
				case <-done:
					t.Fatal("orchestrator exited before half the failure window")
				case <-time.After(time.Until(stalledAt.Add(shortSchemaWaitTiming.failureWindow / 2))):
				}
				setFaultMode(t, control, "pass")
				waitForSchemaPoll(t, log.polls, done, true, 3*time.Second)
				setFaultMode(t, control, "stall-after-ready")
				stalledAt = time.Now()
				waitForSchemaPoll(t, log.polls, done, false, 3*time.Second)
			}
			select {
			case <-done:
				var exit *exec.ExitError
				elapsed := exitedAt.Sub(stalledAt)
				if !errors.As(exitErr, &exit) || exit.ExitCode() != 1 || elapsed < 11900*time.Millisecond || elapsed > 14*time.Second ||
					!strings.Contains(log.output.String(), "orchestrator: start timeout of 12s reached while waiting for the database schema; exiting") {
					t.Fatalf("schema wait exit = %v after %s, want status 1 from a full failure window", exitErr, elapsed)
				}
				t.Logf("schema wait exited after %s", elapsed)
			case <-time.After(time.Until(stalledAt.Add(15 * time.Second))):
				t.Fatal("orchestrator kept waiting after the schema failure window")
			}
		})
	}
}
