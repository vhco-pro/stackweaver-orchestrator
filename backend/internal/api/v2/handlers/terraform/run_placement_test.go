// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestFormatRunPlacement(t *testing.T) {
	res := formatRunPlacement(&models.Run{ID: "run-abc", Attempt: 2, Placement: models.JobPlacement{Driver: "container", Node: "n1"}})
	if res.Type != "placements" || res.ID != "run-abc" || res.Attributes.Attempt != 2 || res.Attributes.Driver != "container" || res.Attributes.Node != "n1" {
		t.Fatalf("placement resource = %+v", res)
	}
}

func TestRunPlacementReportsImagePull(t *testing.T) {
	pull := &models.PlacementImagePull{ImagePull: models.ImagePull{Image: "registry.example.test/team/runner:1", Reason: "access refused"}}
	run := &models.Run{Status: models.RunStatusPlanning, Placement: models.JobPlacement{
		Identity: &models.PlacementIdentity{ImagePull: pull},
	}}
	check := func(want string) {
		t.Helper()
		body, err := json.Marshal(formatRunPlacement(run).Attributes)
		if err != nil {
			t.Fatal(err)
		}
		var attrs map[string]any
		if err := json.Unmarshal(body, &attrs); err != nil {
			t.Fatal(err)
		}
		got, _ := attrs["image-pull"].(string)
		if got != want {
			t.Errorf("image-pull = %q, want %q", got, want)
		}
	}
	check("Waiting for image registry.example.test/team/runner:1: access refused")
	run.Placement.Identity.ImagePull = nil
	check("")
	run.Status = models.RunStatusErrored
	pull.Failed = true
	run.Placement.Identity.ImagePull = pull
	check("Pulling image registry.example.test/team/runner:1: access refused")
}
