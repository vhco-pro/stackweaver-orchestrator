// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func TestRunStatusDetailAttributes(t *testing.T) {
	deadline := time.Date(2026, 12, 27, 12, 0, 0, 123456789, time.FixedZone("UTC+1", 3600))
	run := &models.Run{
		Operation:     models.RunOperationPlanAndApply,
		Status:        models.RunStatusPlanned,
		AutoApply:     true,
		StatusDetail:  "Held for confirmation: the plan replaces 1 resource.",
		PlanExpiresAt: &deadline,
	}
	check := func(detail, expires string) {
		t.Helper()
		attrs := autoApplyAttributeJSON(t, formatRunResponse(run, nil, nil, nil, nil).Attributes)
		if string(attrs["status-detail"]) != detail || string(attrs["plan-expires-at"]) != expires {
			t.Errorf("status-detail and plan-expires-at = %s, %s, want %s, %s", attrs["status-detail"], attrs["plan-expires-at"], detail, expires)
		}
		if string(attrs["auto-apply"]) != "true" || string(attrs["status"]) != `"planned"` {
			t.Errorf("stock attributes changed: auto-apply = %s, status = %s", attrs["auto-apply"], attrs["status"])
		}
	}
	check(`"Held for confirmation: the plan replaces 1 resource."`, `"2026-12-27T11:00:00Z"`)
	run.StatusDetail, run.PlanExpiresAt = "", nil
	check(`""`, "null")
}

func TestAutoApplyStockAttributeShape(t *testing.T) {
	run := &models.Run{Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned, AutoApply: true}
	workspace := &models.Workspace{Name: "example", AutoApply: true, ExecutionMode: "remote", VCSRepository: "example/infra"}
	runAttrs := autoApplyAttributeJSON(t, formatRunResponse(run, nil, nil, nil, nil).Attributes)
	workspaceAttrs := autoApplyAttributeJSON(t, formatWorkspaceResponse(workspace).Attributes)
	delete(runAttrs, "status-detail")
	delete(runAttrs, "plan-expires-at")
	delete(workspaceAttrs, "auto-apply-policy")
	delete(workspaceAttrs, "plan-expiry-hours")
	// The native repository metadata is covered by the repository identity API tests.
	delete(workspaceAttrs, "vcs-repository-current")
	delete(workspaceAttrs, "vcs-status")
	got, err := json.MarshalIndent(map[string]any{"run": runAttrs, "workspace": workspaceAttrs}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/auto-apply-stock-attributes.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.TrimSpace(want)) {
		t.Errorf("stock attributes changed:\n%s", got)
	}
}

func autoApplyAttributeJSON(t *testing.T, attributes any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(attributes)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result
}
