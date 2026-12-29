// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testDrainPeriod = 10 * time.Second

func TestOrchestratorStop(t *testing.T) {
	database := watchdogFixture(t, false)

	t.Run("idle", func(t *testing.T) {
		vars, _ := stopTestEnv(t, database)
		output := &passLog{passes: make(chan string, 64)}
		child, done := startStopTestChild(t, vars, output, 20*time.Second)
		deadline := time.NewTimer(15 * time.Second)
		defer deadline.Stop()
	waitForIdle:
		for {
			select {
			case name := <-output.passes:
				if name == "pending-runs" {
					break waitForIdle
				}
			case err := <-done:
				t.Fatalf("orchestrator exited before finishing a pending-runs pass: %v", err)
			case <-deadline.C:
				t.Fatal("orchestrator did not finish a pending-runs pass")
			}
		}
		signaled := signalStopTestChild(t, child)
		expectStopTestExit(t, done, 0, signaled, 0, 2*time.Second)
	})

	for _, name := range []string{"held-loop", "held-loop-unread-output"} {
		t.Run(name, func(t *testing.T) {
			vars, control := stopTestEnv(t, database)
			setFaultMode(t, control, "stall-statement "+watchedStatements["pending-runs"])
			output := &bytes.Buffer{}
			var sink io.Writer = output
			var pipe *os.File
			if name == "held-loop-unread-output" {
				pipe = unreadOutputPipe(t)
				sink = pipe
			}
			child, done := startStopTestChild(t, vars, sink, 30*time.Second)
			waitForFaultMatch(t, control, done)
			if pipe != nil {
				fillOutputPipe(t, pipe)
			}
			signaled := signalStopTestChild(t, child)
			base := "http://127.0.0.1:" + vars["ORCHESTRATOR_HEALTH_PORT"]
			waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
			waitForEndpoint(t, base+"/livez", http.StatusOK)
			expectStopTestExit(t, done, 1, signaled, testDrainPeriod, testDrainPeriod+2*time.Second)
			if pipe == nil && strings.Count(output.String(), "orchestrator: drain did not finish in 10s; exiting") != 1 {
				t.Fatalf("expected one drain deadline diagnostic, got:\n%s", output)
			}
		})
	}
}

func TestOrchestratorFinishingAfterDrainDeadline(t *testing.T) {
	database := watchdogFixture(t, false)
	vars, control := stopTestEnv(t, database)
	vars["ORCHESTRATOR_TEST_OBSERVE_PASSES"] = "stdout"
	setFaultMode(t, control, "stall-statement "+watchedStatements["pending-runs"])

	stderr := unreadOutputPipe(t)
	stdout := &passLog{passes: make(chan string, 64)}
	child, done := startStopTestChildWithStderr(t, vars, stdout, stderr, 25*time.Second)
	waitForFaultMatch(t, control, done)
	fillOutputPipe(t, stderr)

	signaled := signalStopTestChild(t, child)
	base := "http://127.0.0.1:" + vars["ORCHESTRATOR_HEALTH_PORT"]
	waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
	// Release the worker while the drain diagnostic is still blocked on stderr.
	<-time.After(time.Until(signaled.Add(testDrainPeriod + 250*time.Millisecond)))
	setFaultMode(t, control, "pass")
	expectStopTestExit(t, done, 1, signaled, testDrainPeriod, testDrainPeriod+2*time.Second)
	for range len(stdout.passes) {
		if <-stdout.passes == "pending-runs" {
			return
		}
	}
	t.Fatal("the pending-runs worker did not finish during the blocked diagnostic")
}

func TestOrchestratorDeadlineWithUnreadOutput(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		addr, received := silentTLS(t)
		vars := startTestEnv(t)
		const limit = 3 * time.Second
		vars["ORCHESTRATOR_START_TIMEOUT"] = limit.String()
		putAddress(t, vars, "REDIS", addr)
		vars["REDIS_TLS"] = "true"
		pipe := unreadOutputPipe(t)
		started := time.Now()
		_, done := startStopTestChild(t, vars, pipe, 8*time.Second)
		select {
		case <-received:
		case err := <-done:
			t.Fatalf("orchestrator exited before Redis received the TLS handshake: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("Redis did not receive a TLS handshake")
		}
		fillOutputPipe(t, pipe)
		expectStopTestExit(t, done, 1, started, limit, limit+2*time.Second)
	})

	t.Run("provider-initialization", func(t *testing.T) {
		database := watchdogFixture(t, false)
		vars, control := stopTestEnv(t, database)
		vars["AZURE_DEVOPS_CLIENT_ID"] = "stop-fixture"
		vars["AZURE_DEVOPS_CLIENT_SECRET"] = "stop-fixture"
		const startLimit = 5 * time.Second
		vars["ORCHESTRATOR_START_TIMEOUT"] = startLimit.String()
		setFaultMode(t, control, "stall-statement -- ping")
		pipe := unreadOutputPipe(t)
		child, done := startStopTestChild(t, vars, pipe, 27*time.Second)
		waitForFaultMatch(t, control, done)
		fillOutputPipe(t, pipe)
		setFaultMode(t, control, "pass")
		// If connecting never finished, the start deadline would exit even with this pipe full.
		select {
		case err := <-done:
			t.Fatalf("the child exited before the stop signal: %v", err)
		case <-time.After(startLimit + 2*time.Second):
		}
		base := "http://127.0.0.1:" + vars["ORCHESTRATOR_HEALTH_PORT"]
		waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
		signaled := signalStopTestChild(t, child)
		expectStopTestExit(t, done, 1, signaled, testDrainPeriod, testDrainPeriod+2*time.Second)
	})

	t.Run("stall", func(t *testing.T) {
		database := watchdogFixture(t, false)
		vars, control := stopTestEnv(t, database)
		setFaultMode(t, control, "stall-statement "+watchedStatements["pending-runs"])
		pipe := unreadOutputPipe(t)
		_, done := startStopTestChild(t, vars, pipe, 85*time.Second)
		matched := waitForFaultMatch(t, control, done)
		fillOutputPipe(t, pipe)
		// The watchdog ticks every ten seconds and can spend one second on its line.
		expectStopTestExit(t, done, 3, matched, testStallLimit-time.Second, testStallLimit+12*time.Second)
	})
}

func stopTestEnv(t *testing.T, database string) (map[string]string, string) {
	t.Helper()
	vars, control := schemaChildEnv(t)
	vars["DATABASE_NAME"] = database
	delete(vars, "DATABASE_SCHEMA")
	vars["ORCHESTRATOR_STALL_AFTER"] = testStallLimit.String()
	vars["ORCHESTRATOR_TEST_OBSERVE_PASSES"] = "1"
	vars["STACKWEAVER_VCS_POLLING"] = "disabled"
	return vars, control
}

func startStopTestChild(t *testing.T, vars map[string]string, output io.Writer, timeout time.Duration) (*exec.Cmd, <-chan error) {
	t.Helper()
	return startStopTestChildWithStderr(t, vars, output, output, timeout)
}

func startStopTestChildWithStderr(t *testing.T, vars map[string]string, stdout, stderr io.Writer, timeout time.Duration) (*exec.Cmd, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	child := mainCommand(ctx, isolatedEnv(vars))
	child.Stdout, child.Stderr = stdout, stderr
	if err := child.Start(); err != nil {
		cancel()
		t.Fatalf("starting the orchestrator: %v", err)
	}
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		done <- child.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
		if t.Failed() {
			if output, ok := stdout.(interface{ String() string }); ok {
				t.Logf("orchestrator output:\n%s", output)
			}
		}
	})
	return child, done
}

func signalStopTestChild(t *testing.T, child *exec.Cmd) time.Time {
	t.Helper()
	started := time.Now()
	if err := child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signaling the orchestrator: %v", err)
	}
	return started
}

func expectStopTestExit(t *testing.T, done <-chan error, want int, started time.Time, earliest, latest time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		elapsed := time.Since(started)
		var exit *exec.ExitError
		code := 0
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatalf("waiting for the orchestrator: %v", err)
		}
		if code != want || elapsed < earliest || elapsed > latest {
			t.Fatalf("orchestrator exited with status %d after %s, want status %d between %s and %s", code, elapsed, want, earliest, latest)
		}
		t.Logf("orchestrator exited with status %d after %s", code, elapsed)
	case <-time.After(time.Until(started.Add(latest))):
		t.Fatalf("orchestrator did not exit within %s, want status %d", latest, want)
	}
}

func unreadOutputPipe(t *testing.T) *os.File {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("opening the output pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = writer.Close()
		_ = reader.Close()
	})
	return writer
}

func fillOutputPipe(t *testing.T, writer *os.File) {
	t.Helper()
	fd := int(writer.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatalf("setting the output pipe to nonblocking: %v", err)
	}
	defer func() {
		if err := syscall.SetNonblock(fd, false); err != nil {
			t.Fatalf("restoring blocking writes to the output pipe: %v", err)
		}
	}()
	for _, size := range []int{4096, 1} {
		block := bytes.Repeat([]byte{'x'}, size)
		for {
			if _, err := syscall.Write(fd, block); errors.Is(err, syscall.EAGAIN) {
				break
			} else if err != nil {
				t.Fatalf("filling the output pipe: %v", err)
			}
		}
	}
}
