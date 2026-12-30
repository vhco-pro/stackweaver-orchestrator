// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The offer of a prepare item names the OpenTofu engine; a launcher chooses the executor for every
// other work item itself (D4).
func TestWorkItemOfferEngine(t *testing.T) {
	for kind, want := range map[string]string{
		models.WorkItemConfigurationPrepare:  runnercontract.EngineTofu,
		models.WorkItemConfigurationSnapshot: "",
		models.WorkItemInventoryFileSync:     "",
	} {
		if got := workItemOffer(&models.WorkItem{ID: "wi", Kind: kind}).Engine; got != want {
			t.Errorf("%s: engine %q, want %q", kind, got, want)
		}
	}
}
