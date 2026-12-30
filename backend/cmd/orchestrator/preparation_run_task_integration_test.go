// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// A run task is told the directory the run works in: the recorded one of a version with a tool,
// also after the workspace's setting changed (D2).
func TestRunTaskNamesTheRecordedWorkingDirectory(t *testing.T) {
	f := setupPreparationDispatch(t)
	settings := &models.PreparationSettings{Tool: "custom", Command: "true", WorkingDirectory: "recorded"}
	if err := f.db.Model(&models.ConfigurationVersion{ID: f.version.ID}).Select("PreparationSettings").
		Updates(&models.ConfigurationVersion{PreparationSettings: settings}).Error; err != nil {
		t.Fatal(err)
	}
	run := *f.run
	run.Workspace = *f.workspace
	run.Workspace.WorkingDirectory = "current"
	deps := &taskStageDeps{runRepo: f.runs, appURL: "https://stackweaver.example"}
	stage := &models.TaskStage{Stage: models.TaskStagePrePlan}

	got := deps.stagePayload(t.Context(), stage, &run, &models.Organization{Name: "acme"})
	if got.WorkspaceWorkingDirectory != "recorded" {
		t.Errorf("a prepared run names %q", got.WorkspaceWorkingDirectory)
	}
	run.ConfigurationVersionID = nil
	got = deps.stagePayload(t.Context(), stage, &run, &models.Organization{Name: "acme"})
	if got.WorkspaceWorkingDirectory != "current" {
		t.Errorf("a run without a tool names %q", got.WorkspaceWorkingDirectory)
	}
}
