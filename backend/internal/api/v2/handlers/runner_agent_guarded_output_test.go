// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestGuardedProgressUsesTheMatchedPlanWithoutPrivateValues(t *testing.T) {
	const address = `module.network["secret-key"].terraform_data.fixture[0]`
	plan := models.PlanOutput{"resource_changes": []any{
		map[string]any{"address": address, "change": map[string]any{"actions": []any{"delete", "create"}, "after": "another-secret"}},
	}}
	progress := runnercontract.MutationProgress{Resources: []runnercontract.MutationResourceProgress{
		{Address: address, Action: "update", Status: "completed"},
		{Address: address, Action: "create", Status: "running-with-arbitrary-text"},
		{Address: `terraform_data.unplanned`, Action: "create", Status: "completed"},
		{Address: address, Action: "create", Status: "completed"},
		{Address: address, Action: "delete", Status: "completed"},
	}}
	run := models.Run{ID: "run-fixture", Attempt: 2, PlanOutput: plan}
	row := projectGuardedRunProgress(run, progress, time.Unix(100, 0))
	if row.Phase != "vapply-2" || len(row.Resources) != 1 || row.Resources[0].Address != `module.network[…].terraform_data.fixture[0]` ||
		row.Resources[0].Status != "completed" || row.Summary.Replace != 1 {
		t.Fatalf("unexpected public progress: %+v", row)
	}
	wire, err := json.Marshal(row.Resources)
	if err != nil || strings.Contains(string(wire), "secret") || strings.Contains(string(wire), "arbitrary") {
		t.Fatalf("private values escaped the progress projection: %s (%v)", wire, err)
	}
}
