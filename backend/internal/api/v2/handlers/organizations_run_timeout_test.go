// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// TestOrganizationResponse_CarriesTheRunTimeout covers the organization's level of the run timeout
// (#933, D0) in the response. What a write accepts is applyRunTimeout, in TestApplyProjectRunDefaults.
func TestOrganizationResponse_CarriesTheRunTimeout(t *testing.T) {
	if got := buildTFEOrganizationResponse(&models.Organization{Name: "acme", RunTimeout: 1800}, nil).Attributes.RunTimeout; got != 1800 {
		t.Fatalf("response run-timeout = %d", got)
	}
}
