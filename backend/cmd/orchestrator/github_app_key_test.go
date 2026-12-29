// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
)

// A GitHub App key file that is configured and cannot be used stops the orchestrator before it contacts
// anything, naming the path and the user it runs as. Without the setting it starts as before.
func TestGitHubAppKeyFileAtStartup(t *testing.T) {
	dir := t.TempDir()
	notAKey := filepath.Join(dir, "not-a-key.pem")
	if err := os.WriteFile(notAKey, []byte("SENTINEL-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(dir, "unreadable.pem")
	if err := os.WriteFile(unreadable, []byte("SENTINEL-CONTENT"), 0); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path string
		refused    bool
	}{
		{"missing", filepath.Join(dir, "missing.pem"), true},
		{"unreadable, or not a key when root runs the test", unreadable, true},
		{"not a key", notAKey, true},
		{"not configured", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db, redis := tlstest.NewListener(t), tlstest.NewListener(t)
			var listen net.ListenConfig
			health, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			healthPort := health.Addr().(*net.TCPAddr).Port
			if err := health.Close(); err != nil {
				t.Fatal(err)
			}
			vars := map[string]string{
				"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(db.Port()),
				"REDIS_HOST": "127.0.0.1", "REDIS_PORT": strconv.Itoa(redis.Port()),
				"ORCHESTRATOR_HEALTH_HOST": "127.0.0.1", "ORCHESTRATOR_HEALTH_PORT": strconv.Itoa(healthPort),
			}
			if tt.path != "" {
				vars["GITHUB_APP_ID"], vars["GITHUB_APP_NAME"], vars["GITHUB_APP_PRIVATE_KEY_PATH"] = "1", "test-app", tt.path
			}
			code, out := runMain(t, isolatedEnv(vars), 60*time.Second)
			// These listeners never answer as a server, so the run fails either way: what differs is
			// whether it got as far as contacting one.
			if code == 0 {
				t.Fatalf("exit code 0\n%s", out)
			}
			contacted := db.Accepted()+redis.Accepted() > 0
			if contacted == tt.refused {
				t.Errorf("contacted a server = %v, refused = %v\n%s", contacted, tt.refused, out)
			}
			if strings.Contains(out, "SENTINEL") {
				t.Errorf("the output holds the file's content:\n%s", out)
			}
			if !tt.refused {
				return
			}
			for _, want := range []string{tt.path, fmt.Sprintf("user %d", os.Geteuid())} {
				if !strings.Contains(out, want) {
					t.Errorf("the output does not contain %q:\n%s", want, out)
				}
			}
		})
	}
}
