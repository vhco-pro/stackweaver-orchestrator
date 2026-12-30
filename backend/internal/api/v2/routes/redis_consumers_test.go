// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

const consumersChildEnv = "V2ROUTES_REDIS_CONSUMERS_CHILD"

// consumerWarnings are the five Redis consumers' degrade messages.
var consumerWarnings = []string{
	"Failed to initialize Redis queue for log streaming",
	"Failed to initialize Redis queue for inventory sync",
	"Failed to initialize Redis queue for ADO webhook",
	"Failed to initialize Redis queue for Ansible",
}

// TestRedisConsumersChild builds the full router with no database and no exchange client, with
// each consumer's deadline at 100 ms, and prints how long SetupRoutes took. It does nothing in a
// normal run.
func TestRedisConsumersChild(t *testing.T) {
	if os.Getenv(consumersChildEnv) != "1" {
		t.Skip("child for TestRedisConsumersDegradeWithinDeadline")
	}
	defer v2routes.SetRedisClientDeadline(100 * time.Millisecond)()
	prepared, err := queue.Prepare(queue.ConfigFromEnv())
	if err != nil {
		fmt.Println("CONFIG_ERROR", err)
		return
	}
	fmt.Println("PREPARED")
	if os.Getenv("CHILD_WAIT_GO") == "1" {
		bufio.NewScanner(os.Stdin).Scan()
	}
	manager, err := vcs.NewGitHubAppManager()
	if err != nil || !manager.IsEnabled() {
		fmt.Println("GITHUB_ERROR", err)
		return
	}
	start := time.Now()
	routes.SetupRoutes(nil, nil, nil, prepared, nil, nil, nil, nil, nil, manager, nil, nil)
	fmt.Printf("SETUP %d\n", time.Since(start).Milliseconds())
}

// silentRedis accepts connections and never answers. With tlsCfg it completes the TLS handshake
// first and records the client certificate's common name.
type silentRedis struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
	certs []string
}

func newSilentRedis(t *testing.T, tlsCfg *tls.Config) *silentRedis {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	s := &silentRedis{ln: ln}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			if tlsCfg == nil {
				continue
			}
			go func() {
				tc := tls.Server(c, tlsCfg)
				if err := tc.HandshakeContext(context.Background()); err != nil {
					return
				}
				s.mu.Lock()
				if peers := tc.ConnectionState().PeerCertificates; len(peers) > 0 {
					s.certs = append(s.certs, peers[0].Subject.CommonName)
				}
				s.mu.Unlock()
			}()
		}
	}()
	return s
}

func (s *silentRedis) counts() (int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns), append([]string(nil), s.certs...)
}

func githubAppEnv(t *testing.T) map[string]string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating an app key: %v", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	return map[string]string{
		"GITHUB_APP_ID": "1", "GITHUB_APP_NAME": "stackweaver-redis-consumers-test",
		"GITHUB_APP_PRIVATE_KEY": keyPEM,
		// A given signing key spares the child generating two RSA keys inside the timed setup.
		"OIDC_SIGNING_KEY":         keyPEM,
		"GITHUB_APP_CLIENT_ID":     "Iv1.redis-consumers-test",
		"GITHUB_APP_CLIENT_SECRET": "redis-consumers-test-secret",
		"GITHUB_WEBHOOK_SECRET":    "redis-consumers-test-webhook",
	}
}

// runConsumersChild runs the child against Redis at addr with vars, calling afterPrepare once the
// child has prepared its configuration, and returns the child's output once it exits.
func runConsumersChild(t *testing.T, addr string, vars map[string]string, afterPrepare func()) string {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	env := []string{
		consumersChildEnv + "=1", "DEV_INSECURE_KEY=1", "GIN_MODE=release",
		"REDIS_HOST=" + host, "REDIS_PORT=" + port,
		// No storage: its client would retry an unreachable endpoint for seconds.
		"STORAGE_BACKEND=none",
	}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "GOCOVERDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range githubAppEnv(t) {
		env = append(env, k+"="+v)
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRedisConsumersChild$", "-test.count=1") //nolint:gosec // G204: os.Args[0] is this test binary
	cmd.Env = env
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("child stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("child stdout: %v", err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the child: %v", err)
	}
	var out strings.Builder
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		out.WriteString(line + "\n")
		if line == "PREPARED" && afterPrepare != nil {
			afterPrepare()
			_, _ = io.WriteString(stdin, "GO\n")
		}
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the child failed: %v\n%s", err, out.String())
	}
	return out.String()
}

func setupMillis(t *testing.T, out string) int {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		var ms int
		if _, err := fmt.Sscanf(line, "SETUP %d", &ms); err == nil {
			return ms
		}
	}
	t.Fatalf("the child printed no SETUP line:\n%s", out)
	return 0
}

// TestRedisConsumersDegradeWithinDeadline: against a Redis that accepts TCP and never answers,
// SetupRoutes with each consumer's deadline at 100 ms returns within a second, each of the five
// consumers makes one connection attempt and degrades. The router runs in a re-run of the test
// binary, because it starts Redis work that outlives the call.
func TestRedisConsumersDegradeWithinDeadline(t *testing.T) {
	srv := newSilentRedis(t, nil)
	out := runConsumersChild(t, srv.ln.Addr().String(), nil, nil)
	if ms := setupMillis(t, out); ms >= 1000 {
		t.Errorf("SetupRoutes took %d ms, want under 1000", ms)
	}
	if n, _ := srv.counts(); n != 5 {
		t.Errorf("the Redis saw %d connection attempts, want one from each of the five consumers", n)
	}
	for _, w := range consumerWarnings {
		if !strings.Contains(out, w) {
			t.Errorf("no consumer degraded with %q:\n%s", w, out)
		}
	}
	if got := strings.Count(out, "Failed to initialize Redis queue for inventory sync"); got != 2 {
		t.Errorf("%d inventory sync consumers degraded, want 2", got)
	}
}

// TestRedisConsumersPresentThePreparedCertificate: the consumers' TLS handshakes present the client
// certificate Prepare read, even after the files changed.
func TestRedisConsumersPresentThePreparedCertificate(t *testing.T) {
	ca := tlstest.NewCA(t, "redis-ca")
	srv := newSilentRedis(t, &tls.Config{
		Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").TLS},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS12,
	})
	dir := t.TempDir()
	prepared := ca.Client(t, "prepared-client")
	certFile := tlstest.WriteFile(t, dir, "tls.crt", prepared.CertPEM)
	keyFile := tlstest.WriteFile(t, dir, "tls.key", prepared.KeyPEM)
	swap := func() {
		other := ca.Client(t, "swapped-client")
		if err := os.WriteFile(certFile, other.CertPEM, 0o600); err != nil {
			t.Errorf("swapping the certificate: %v", err)
		}
		if err := os.WriteFile(keyFile, other.KeyPEM, 0o600); err != nil {
			t.Errorf("swapping the key: %v", err)
		}
	}
	runConsumersChild(t, srv.ln.Addr().String(), map[string]string{
		"REDIS_TLS": "true", "REDIS_TLS_CA_FILE": tlstest.WriteFile(t, dir, "ca.pem", ca.PEM),
		"REDIS_TLS_CERT_FILE": certFile, "REDIS_TLS_KEY_FILE": keyFile, "CHILD_WAIT_GO": "1",
	}, swap)
	// The handshakes complete asynchronously on the server side.
	deadline := time.Now().Add(2 * time.Second)
	var certs []string
	for time.Now().Before(deadline) {
		if _, certs = srv.counts(); len(certs) >= 5 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(certs) != 5 {
		t.Fatalf("%d consumer handshakes completed, want 5: %v", len(certs), certs)
	}
	for _, cn := range certs {
		if cn != "prepared-client" {
			t.Errorf("a consumer presented %q, want the prepared certificate", cn)
		}
	}
}
