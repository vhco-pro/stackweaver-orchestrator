// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"
	"testing"
)

func TestHealthAddressDefaultsToPort9090(t *testing.T) {
	t.Setenv("ORCHESTRATOR_HEALTH_PORT", "")
	if err := os.Unsetenv("ORCHESTRATOR_HEALTH_PORT"); err != nil {
		t.Fatal(err)
	}

	_, port, err := healthAddress()
	if err != nil || port != 9090 {
		t.Fatalf("healthAddress() returned port %d, error %v, want 9090", port, err)
	}
}
