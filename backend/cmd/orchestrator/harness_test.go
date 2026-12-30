// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	mainChildEnv       = "ORCHESTRATOR_TEST_RUN_MAIN"
	shortSchemaWaitEnv = "ORCHESTRATOR_TEST_SHORT_SCHEMA_WAIT"
)

var shortSchemaWaitTiming = schemaWaitTiming{
	interval:      500 * time.Millisecond,
	checkTimeout:  time.Second,
	failureWindow: 12 * time.Second,
}

// TestRunMain is main, run in a re-run of this test binary; it does nothing in a normal run.
func TestRunMain(t *testing.T) {
	if os.Getenv(mainChildEnv) != "1" {
		t.Skip("runs main for the startup tests")
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append(os.Args[:1], os.Args[i+1:]...)
			break
		}
	}
	timing := defaultSchemaWaitTiming
	if os.Getenv(shortSchemaWaitEnv) == "1" {
		timing = shortSchemaWaitTiming
	}
	var finished func(string)
	switch os.Getenv("ORCHESTRATOR_TEST_OBSERVE_PASSES") {
	case "1":
		finished = func(name string) { fmt.Fprintln(os.Stderr, "test pass finished:", name) }
	case "stdout":
		finished = func(name string) { _, _ = fmt.Fprintln(os.Stdout, "test pass finished:", name) }
	}
	run(timing, finished)
}

func isolatedEnv(vars map[string]string) []string {
	env := []string{mainChildEnv + "=1"}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "GOCOVERDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env
}

// runMain runs main in a child with env and returns its exit code and output.
func runMain(t *testing.T, env []string, timeout time.Duration) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := mainCommand(ctx, env)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	default:
		t.Fatalf("running main: %v\n%s", err, out)
		return -1, ""
	}
}

func mainCommand(ctx context.Context, env []string, args ...string) *exec.Cmd {
	childArgs := append([]string{"-test.run=^TestRunMain$", "-test.count=1", "--"}, args...)
	cmd := exec.CommandContext(ctx, os.Args[0], childArgs...) //nolint:gosec // G204: os.Args[0] is this test binary
	cmd.Env = env
	return cmd
}

func listenLocal(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("listening on %s: %v", addr, err)
	}
	return ln
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln := listenLocal(t, "127.0.0.1:0")
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return ln.Addr().String()
}

func putAddress(t *testing.T, vars map[string]string, prefix, addr string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	vars[prefix+"_HOST"], vars[prefix+"_PORT"] = host, port
}
