// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

func runnerTestPublicationCapacity(t *testing.T) *state.PublicationCapacity {
	t.Helper()
	profile := runnercontract.PublicationProfile{Name: runnercontract.PublicationStandard, Qualification: "test-profile-one"}
	capacity, err := state.NewPublicationCapacity(state.PublicationBudget{MemoryBytes: 2 << 30, ScratchBytes: 128 << 20, Operations: 4},
		[]runnercontract.PublicationProfile{profile}, func(runnercontract.PublicationProfile) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return capacity
}
