// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
)

const mainChildEnv = "ORCHESTRATOR_TEST_RUN_MAIN"

// TestRunMain is main, run in a re-run of this test binary; it does nothing in a normal run.
func TestRunMain(t *testing.T) {
	if os.Getenv(mainChildEnv) != "1" {
		t.Skip("runs main for the startup tests")
	}
	main()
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
func runMain(t *testing.T, env []string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunMain$", "-test.count=1") //nolint:gosec // G204: os.Args[0] is this test binary
	cmd.Env = env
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

// TestRedisConfigError: each D1 syntax, combination and file case stops the orchestrator at
// startup, naming the variable and not its value, before it contacts the database.
func TestRedisConfigError(t *testing.T) {
	for _, tc := range tlstest.RedisConfigCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			db := tlstest.NewListener(t)
			vars := map[string]string{"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(db.Port())}
			for k, v := range tc.Env {
				vars[k] = v
			}
			code, out := runMain(t, isolatedEnv(vars))
			if code == 0 {
				t.Fatalf("main exited 0, want a refusal\n%s", out)
			}
			if !strings.Contains(out, tc.Variable+":") {
				t.Errorf("output does not name %s:\n%s", tc.Variable, out)
			}
			if strings.Contains(out, tc.Secret) {
				t.Errorf("output contains the rejected value:\n%s", out)
			}
			if n := db.Accepted(); n != 0 {
				t.Errorf("the database saw %d connection(s), want none", n)
			}
		})
	}
}

// recordingRedis terminates TLS in front of a plain miniredis and records, per connection, the
// client certificate, the command names and AUTH user names the client sent (never a password),
// and the replies.
type recordingRedis struct {
	ln        net.Listener
	mu        sync.Mutex
	certs     []string
	commands  []string
	users     []string
	responses bytes.Buffer
}

func newRecordingRedis(t *testing.T, cfg *tls.Config, backend string) *recordingRedis {
	t.Helper()
	r := &recordingRedis{}
	cfg = cfg.Clone()
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(cs.PeerCertificates) > 0 {
			r.certs = append(r.certs, cs.PeerCertificates[0].Subject.CommonName)
		}
		return nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.proxy(c, backend)
		}
	}()
	return r
}

func (r *recordingRedis) proxy(c net.Conn, backend string) {
	defer func() { _ = c.Close() }()
	up, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", backend)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := up.Read(buf)
			if n > 0 {
				r.mu.Lock()
				r.responses.Write(buf[:n])
				r.mu.Unlock()
				_, _ = c.Write(buf[:n])
			}
			if err != nil {
				_ = c.Close()
				return
			}
		}
	}()
	in := bufio.NewReader(io.TeeReader(c, up))
	for {
		args, err := readCommand(in)
		if err != nil {
			return
		}
		r.record(args)
	}
}

func (r *recordingRedis) record(args []string) {
	if len(args) == 0 {
		return
	}
	name := strings.ToUpper(args[0])
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commands = append(r.commands, name)
	switch {
	case name == "AUTH" && len(args) == 3:
		r.users = append(r.users, args[1])
	case name == "HELLO":
		for i := 1; i+2 < len(args); i++ {
			if strings.EqualFold(args[i], "AUTH") {
				r.users = append(r.users, args[i+1])
			}
		}
	}
}

// readCommand reads one RESP array of bulk strings, as a client sends a command.
func readCommand(in *bufio.Reader) ([]string, error) {
	line, err := in.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, errors.New("not an array")
	}
	n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for range n {
		head, err := in.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(head, "$")))
		if err != nil {
			return nil, err
		}
		data := make([]byte, size+2)
		if _, err := io.ReadFull(in, data); err != nil {
			return nil, err
		}
		args = append(args, string(data[:size]))
	}
	return args, nil
}

// TestRedisTLSStart: with the TLS environment of the core wiring case, main connects to a TLS-only
// Redis presenting its client certificate, authenticates as the ACL user and pings, then goes on
// to the database, which refuses it.
func TestRedisTLSStart(t *testing.T) {
	ca := tlstest.NewCA(t, "redis-ca")
	dir := t.TempDir()
	client := ca.Client(t, "orchestrator-client")
	mr := miniredis.RunT(t)
	mr.RequireUserAuth("sw", "SECRET-pw")
	rec := newRecordingRedis(t, &tls.Config{
		Certificates: []tls.Certificate{ca.Server(t, "redis.test").TLS},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
		MinVersion:   tls.VersionTLS12,
	}, mr.Addr())
	host, port, _ := net.SplitHostPort(rec.ln.Addr().String())
	db := tlstest.NewListener(t)

	code, out := runMain(t, isolatedEnv(map[string]string{
		"REDIS_HOST": host, "REDIS_PORT": port, "REDIS_TLS": "true",
		"REDIS_TLS_CA_FILE":     tlstest.WriteFile(t, dir, "ca.pem", ca.PEM),
		"REDIS_TLS_SERVER_NAME": "redis.test",
		"REDIS_TLS_CERT_FILE":   tlstest.WriteFile(t, dir, "tls.crt", client.CertPEM),
		"REDIS_TLS_KEY_FILE":    tlstest.WriteFile(t, dir, "tls.key", client.KeyPEM),
		"REDIS_USERNAME":        "sw", "REDIS_TLS_PASSWORD": "SECRET-pw",
		"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(db.Port()),
	}))
	if code == 0 {
		t.Fatalf("main exited 0 with a database that closes every connection:\n%s", out)
	}
	rec.mu.Lock()
	certs, commands, users, responses := rec.certs, rec.commands, rec.users, rec.responses.String()
	rec.mu.Unlock()
	if len(certs) == 0 || certs[0] != "orchestrator-client" {
		t.Errorf("client certificates presented: %v, want orchestrator-client", certs)
	}
	if len(users) == 0 || users[0] != "sw" {
		t.Errorf("AUTH or HELLO users: %v (commands %v), want sw", users, commands)
	}
	if !strings.Contains(strings.Join(commands, " "), "PING") || !strings.Contains(responses, "PONG") {
		t.Errorf("no successful PING: commands %v", commands)
	}
	if strings.Contains(out, "Failed to connect to Redis") {
		t.Errorf("main reports a Redis failure:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := ""
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], "{") {
			last = lines[i]
			break
		}
	}
	if !strings.Contains(last, "Failed to connect to database") {
		t.Errorf("main's last log line is %q, want the database connection error", last)
	}
	if db.Accepted() == 0 {
		t.Error("main never reached the database")
	}
	if strings.Contains(out, "SECRET") {
		t.Errorf("output holds the Redis password:\n%s", out)
	}
}

// TestDatabaseConfigFromEnv: the three certificate variables land in the database configuration.
func TestDatabaseConfigFromEnv(t *testing.T) {
	t.Setenv("DATABASE_SSLROOTCERT", "system")
	t.Setenv("DATABASE_SSLCERT", "/certs/tls.crt")
	t.Setenv("DATABASE_SSLKEY", "/certs/tls.key")
	cfg := databaseConfigFromEnv()
	if cfg.SSLRootCert != "system" || cfg.SSLCert != "/certs/tls.crt" || cfg.SSLKey != "/certs/tls.key" {
		t.Errorf("certificate settings = %q, %q, %q", cfg.SSLRootCert, cfg.SSLCert, cfg.SSLKey)
	}
}
