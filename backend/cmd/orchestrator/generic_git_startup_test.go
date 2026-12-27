// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestStartupRefusesInvalidGitPrivateHosts(t *testing.T) {
	const child = "TEST_INVALID_GIT_PRIVATE_HOSTS"
	if os.Getenv(child) == "1" {
		os.Args = os.Args[:1]
		main()
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStartupRefusesInvalidGitPrivateHosts$") //nolint:gosec // rerun this test binary to check the process exit
	cmd.Dir = t.TempDir()
	// Invalid Redis configuration also stops the child before opening any connections.
	cmd.Env = []string{child + "=1", "STACKWEAVER_VCS_PRIVATE_HOSTS=git.example.test:443", "REDIS_TLS=invalid"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "STACKWEAVER_VCS_PRIVATE_HOSTS") {
		t.Fatalf("startup = %v, %s. Want exit 1 naming STACKWEAVER_VCS_PRIVATE_HOSTS", err, out)
	}
}
