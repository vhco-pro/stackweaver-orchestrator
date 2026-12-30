// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"golang.org/x/sys/unix"
)

// refusedLocalAddr keeps a port bound without listening, so it refuses connections until cleanup.
func refusedLocalAddr(t *testing.T) string {
	t.Helper()
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		t.Fatalf("opening a socket for the refusal: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("closing the refusal socket: %v", err)
		}
	})
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("binding the refusal socket: %v", err)
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatalf("reading the refusal socket address: %v", err)
	}
	local, ok := addr.(*unix.SockaddrInet4)
	if !ok {
		t.Fatalf("refusal socket address has type %T, want IPv4", addr)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(local.Port))
}

func proxyForStart(t *testing.T, mode, upstream string) string {
	t.Helper()
	addr, _ := startFaultProxy(t, mode, upstream)
	return addr
}

func startFaultProxy(t *testing.T, mode, upstream string) (addr, control string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "faultproxy")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".") //nolint:gosec // builds the repository's test proxy
	build.Dir = filepath.Join("..", "..", "..", "scripts", "faultproxy")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the fault proxy: %v\n%s", err, out)
	}
	addr, control = freeLocalAddr(t), freeLocalAddr(t)
	cmd := exec.CommandContext(t.Context(), bin, "-listen", addr, "-upstream", upstream, "-control", control, "-mode", mode) //nolint:gosec // runs the test proxy built above
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the fault proxy: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	waitForEndpoint(t, "http://"+control+"/mode", http.StatusOK)
	return addr, "http://" + control + "/mode"
}

func waitForEndpoint(t *testing.T, target string, want int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Second}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == want {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s to answer %d: %v", target, want, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// silentTLS accepts a ClientHello and leaves the handshake pending.
func silentTLS(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	ln := listenLocal(t, "127.0.0.1:0")
	t.Cleanup(func() { _ = ln.Close() })
	received := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var handshake [1]byte
		if _, err := io.ReadFull(conn, handshake[:]); err == nil && handshake[0] == 22 {
			close(received)
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	return ln.Addr().String(), received
}

func startTestEnv(t *testing.T) map[string]string {
	t.Helper()
	vars := map[string]string{"ORCHESTRATOR_START_TIMEOUT": "20s"}
	putAddress(t, vars, "ORCHESTRATOR_HEALTH", freeLocalAddr(t))
	return vars
}

func TestOrchestratorStartTimeout(t *testing.T) {
	for _, dependency := range []string{"Redis", "database"} {
		t.Run(dependency, func(t *testing.T) {
			vars := startTestEnv(t)
			var received <-chan struct{}
			if dependency == "Redis" {
				var addr string
				addr, received = silentTLS(t)
				putAddress(t, vars, "REDIS", addr)
				vars["REDIS_TLS"] = "true"
			} else {
				putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
				putAddress(t, vars, "DATABASE", proxyForStart(t, "stall", freeLocalAddr(t)))
			}
			started := time.Now()
			// The outer deadline also allows for launching and reaping the child.
			code, output := runMain(t, isolatedEnv(vars), 45*time.Second)
			elapsed := time.Since(started)
			if received != nil {
				select {
				case <-received:
				default:
					t.Error("Redis did not receive a TLS handshake")
				}
			}
			if code != 1 || elapsed < 20*time.Second ||
				!strings.Contains(output, "orchestrator: start timeout of 20s reached while waiting for "+dependency+"; exiting") {
				t.Fatalf("exit %d after %v, want 1 from the 20s %s timeout\n%s", code, elapsed, dependency, output)
			}
		})
	}
}

func TestOrchestratorStartRefused(t *testing.T) {
	for _, dependency := range []string{"Redis", "database"} {
		t.Run(dependency, func(t *testing.T) {
			vars := startTestEnv(t)
			refused := refusedLocalAddr(t)
			if dependency == "Redis" {
				putAddress(t, vars, "REDIS", refused)
			} else {
				putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
				putAddress(t, vars, "DATABASE", refused)
			}
			// Let the child report the refusal even if Redis retries or the host is busy.
			code, output := runMain(t, isolatedEnv(vars), 30*time.Second)
			if code != 1 || !strings.Contains(output, "Failed to connect to "+dependency) ||
				!strings.Contains(output, "connection refused") || strings.Contains(output, "start timeout") {
				t.Fatalf("exit %d, want exit 1 from the %s connection refusal\n%s", code, dependency, output)
			}
		})
	}
}

func TestOrchestratorStopWhileConnecting(t *testing.T) {
	addr, received := silentTLS(t)
	vars := startTestEnv(t)
	putAddress(t, vars, "REDIS", addr)
	vars["REDIS_TLS"] = "true"
	vars["ORCHESTRATOR_START_TIMEOUT"] = "1m"
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := mainCommand(ctx, isolatedEnv(vars))
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
	select {
	case <-received:
	case <-ctx.Done():
		t.Fatal("Redis did not receive a TLS handshake")
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("stopping during a handshake: %v\n%s", err, &output)
	}
}

type schemaWaitOutput struct {
	buffer  bytes.Buffer
	waiting chan struct{}
}

func (out *schemaWaitOutput) Write(p []byte) (int, error) {
	n, err := out.buffer.Write(p)
	if out.waiting != nil && bytes.Contains(out.buffer.Bytes(), []byte("Waiting for the API to migrate the database")) {
		close(out.waiting)
		out.waiting = nil
	}
	return n, err
}

func TestOrchestratorHealthcheckDuringSchemaWait(t *testing.T) {
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || dsn.Hostname() == "" || dsn.Path == "" {
		t.Fatal("TEST_DATABASE_URL must name the test PostgreSQL database")
	}
	addr := freeLocalAddr(t)
	hostPort := dsn.Port()
	if hostPort == "" {
		hostPort = "5432"
	}
	password, _ := dsn.User.Password()
	vars := map[string]string{
		"DATABASE_HOST": dsn.Hostname(), "DATABASE_PORT": hostPort,
		"DATABASE_USER": dsn.User.Username(), "DATABASE_PASSWORD": password,
		"DATABASE_NAME": strings.TrimPrefix(dsn.Path, "/"), "DATABASE_SSLMODE": dsn.Query().Get("sslmode"),
		"DATABASE_SCHEMA": "orchestrator_healthcheck_missing",
	}
	vars["ENCRYPTION_KEY"] = strings.Repeat("12", 32) // fixture key for a child that writes no data
	if vars["DATABASE_SSLMODE"] == "" {
		vars["DATABASE_SSLMODE"] = "disable"
	}
	putAddress(t, vars, "ORCHESTRATOR_HEALTH", addr)
	putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	env := isolatedEnv(vars)
	cmd := mainCommand(ctx, env)
	waiting := make(chan struct{})
	output := schemaWaitOutput{waiting: waiting}
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("orchestrator output:\n%s", &output.buffer)
		}
	})
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("orchestrator did not reach the schema wait")
	}
	base := "http://" + addr
	waitForEndpoint(t, base+"/livez", http.StatusOK)
	waitForEndpoint(t, base+"/readyz", http.StatusServiceUnavailable)
	if out, err := mainCommand(ctx, env, "healthcheck").CombinedOutput(); err != nil {
		t.Fatalf("healthcheck while awaiting schema: %v\n%s", err, out)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("expected a graceful stop during the schema wait: %v\n%s", err, &output.buffer)
	}
}
