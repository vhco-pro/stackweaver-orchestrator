// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What an executor is served for an ad hoc command launched in check mode or diff mode (#1400).
//
// Gated behind `integration`. Every row is removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestJobArtifacts_AdHoc

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// AC-01, AC-04: a dry run is served as adhoc_check, which an executor from before it refuses, with the
// same generated playbook as a plain command. A relaunch is served as its original was.
func TestJobArtifacts_AdHocCheckModeIsItsOwnWireType(t *testing.T) {
	f := setupMachineCredentials(t)
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db), repository.NewProjectRepository(f.db), nil)
	play, err := ansible.BuildAdHocPlaybook("command", "uptime")
	if err != nil {
		t.Fatal(err)
	}
	type served struct {
		PlaybookPath    string `json:"playbook_path"`
		PlaybookContent string `json:"playbook_content"`
		JobConfig       struct {
			JobType  string `json:"job_type"`
			DiffMode bool   `json:"diff_mode"`
		} `json:"job_config"`
	}
	fetch := func(t *testing.T, job *models.AnsibleJob) served {
		t.Helper()
		t.Cleanup(func() { f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{}) })
		// Runner a1 holds the job, as after an accepted offer.
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).
			Updates(map[string]any{"status": models.AnsibleJobStatusRunning, "runner_id": f.runnerA1.ID, "agent_pool_id": f.poolA}).Error; err != nil {
			t.Fatal(err)
		}
		rec := f.artifacts(t, job.ID)
		var got served
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("artifacts = %d %s (%v), want 200", rec.Code, rec.Body, err)
		}
		return got
	}
	for _, c := range []struct {
		check, diff bool
		wire        string
	}{
		{false, false, "adhoc"},
		{false, true, "adhoc"},
		{true, false, "adhoc_check"},
		{true, true, "adhoc_check"},
	} {
		t.Run(fmt.Sprintf("check %t diff %t", c.check, c.diff), func(t *testing.T) {
			want := served{PlaybookPath: "adhoc.yml", PlaybookContent: string(play)}
			want.JobConfig.JobType, want.JobConfig.DiffMode = c.wire, c.diff
			original, err := jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{
				ProjectID: f.projectA, InventoryID: f.inventory, Module: "command", ModuleArgs: "uptime", CheckMode: c.check, DiffMode: c.diff,
			})
			if err != nil {
				t.Fatal(err)
			}
			// Before the original is claimed, which moves it to a pool the project may not name.
			relaunch, err := jobs.RelaunchJob(t.Context(), original.ID, nil)
			if err != nil {
				t.Fatal(err)
			}
			for name, job := range map[string]*models.AnsibleJob{"command": original, "relaunch": relaunch} {
				if got := fetch(t, job); got != want {
					t.Errorf("the %s is served as %+v, want %+v", name, got, want)
				}
			}
		})
	}
}
