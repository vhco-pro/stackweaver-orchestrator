// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestStartupVCSPolling(t *testing.T) {
	const child = "TEST_VCS_POLLING_STARTUP"
	if os.Getenv(child) == "1" {
		os.Args = os.Args[:1]
		main()
		return
	}

	var listen net.ListenConfig
	occupied, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil {
			t.Error(err)
		}
	})
	_, port, err := net.SplitHostPort(occupied.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		value   string
		want    []string
		refused bool
	}{
		{"unknown word", "paused", []string{"STACKWEAVER_VCS_POLLING", "paused", "enabled, true, 1, yes, on", "disabled, false, 0, no, off"}, true},
		{"empty", "", []string{"STACKWEAVER_VCS_POLLING", "enabled, true, 1, yes, on", "disabled, false, 0, no, off"}, true},
		{"off", "OfF", []string{"STACKWEAVER_VCS_POLLING", "enabled=false"}, false},
		{"on", "ON", []string{"STACKWEAVER_VCS_POLLING", "enabled=true"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStartupVCSPolling$") //nolint:gosec // rerun this test binary to check startup
			cmd.Dir = t.TempDir()
			// Invalid Redis configuration stops the child before it opens any connections.
			cmd.Env = []string{
				child + "=1", "STACKWEAVER_VCS_POLLING=" + tt.value, "REDIS_TLS=invalid",
				"ORCHESTRATOR_HEALTH_HOST=127.0.0.1", "ORCHESTRATOR_HEALTH_PORT=" + port,
			}
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("startup = %v, %s. Want exit 1", err, out)
			}
			if reachedRedis := strings.Contains(string(out), "REDIS_TLS"); reachedRedis == tt.refused {
				t.Errorf("startup reached Redis validation = %t, want %t. Output: %s", reachedRedis, !tt.refused, out)
			}
			for _, want := range tt.want {
				if !strings.Contains(string(out), want) {
					t.Fatalf("startup output missing %q in %s", want, out)
				}
			}
		})
	}
}
