// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// AC-13: a relaunch would run a job bound to the host that called as an ordinary one, and one without
// its host on the whole inventory (#1647).
func TestRelaunch_RefusesCallbackJobs(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.launch(t, nil)
	if code != http.StatusCreated {
		t.Fatalf("launching the template = HTTP %d: %s", code, body)
	}
	launched := f.latest(t)
	for name, limit := range map[string]string{"with its host": "web1", "without a host": ""} {
		t.Run(name, func(t *testing.T) {
			job := launched
			job.ID, job.Limit, job.CallbackAddress, job.Status = uuid.New(), limit, "192.0.2.7", models.AnsibleJobStatusFailed
			if err := f.db.Omit("Project", "Playbook", "Inventory", "Template", "Credentials").Create(&job).Error; err != nil {
				t.Fatal(err)
			}
			before := f.templateJobs(t)
			code, body := f.relaunch(t, job)
			if code != http.StatusConflict || !strings.Contains(string(body), callbackJobRelaunchDetail) {
				t.Errorf("relaunch = HTTP %d, want 409 with %q: %s", code, callbackJobRelaunchDetail, body)
			}
			if after := f.templateJobs(t); after != before {
				t.Errorf("the refused relaunch stored %d jobs", after-before)
			}
		})
	}
}
