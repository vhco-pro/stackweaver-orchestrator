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

func TestGuardedProgressIndexesMaskedInstancesByTheirPlanRows(t *testing.T) {
	const first = `terraform_data.fixture["first-secret"]`
	const second = `terraform_data.fixture["second-secret"]`
	run := models.Run{PlanOutput: models.PlanOutput{"resource_changes": []any{
		map[string]any{"address": first, "change": map[string]any{"actions": []any{"create"}}},
		map[string]any{"address": "terraform_data.unchanged", "change": map[string]any{"actions": []any{"no-op"}}},
		map[string]any{"address": second, "change": map[string]any{"actions": []any{"create"}}},
	}}}
	progress := runnercontract.MutationProgress{Resources: []runnercontract.MutationResourceProgress{
		{Address: second, Action: "create", Status: "failed"},
		{Address: first, Action: "create", Status: "completed"},
	}}
	row := projectGuardedRunProgress(run, progress, time.Unix(100, 0))
	wire, err := json.Marshal(row.Resources)
	if err != nil {
		t.Fatal(err)
	}
	const want = `[{"address":"terraform_data.fixture[…]","status":"failed","action":"create","resource_index":2},{"address":"terraform_data.fixture[…]","status":"completed","action":"create","resource_index":0}]`
	if string(wire) != want {
		t.Fatalf("public progress = %s, want %s", wire, want)
	}
}
