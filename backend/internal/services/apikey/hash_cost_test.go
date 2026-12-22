// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !integration

package apikey

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// TestHashKey_UsesTheDefaultCost pins what a released binary stores. The integration build uses a
// cheaper cost, so this test exists only without that tag.
func TestHashKey_UsesTheDefaultCost(t *testing.T) {
	hash, err := HashKey("tfe-cost")
	if err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatal(err)
	}
	if cost != bcrypt.DefaultCost {
		t.Errorf("bcrypt cost = %d, want %d", cost, bcrypt.DefaultCost)
	}
}
