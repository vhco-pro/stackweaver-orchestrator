// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/core/models"
)

func TestEventTaskOutput_RowsWithoutEventData(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event models.AnsibleJobEvent
		want  string
	}{
		{"executor notice", models.AnsibleJobEvent{Event: "workload_identity", Stdout: "The job signs in.\n"}, "The job signs in."},
		{"executor error", models.AnsibleJobEvent{Event: "galaxy_install_failed", Stderr: "ERROR! could not resolve\n", Failed: true}, "ERROR! could not resolve"},
		{"executor output and error", models.AnsibleJobEvent{Event: "galaxy_install_failed", Stdout: "Installing\n", Stderr: "ERROR!\n"}, "Installing\nERROR!"},
		{"server notice", models.AnsibleJobEvent{Event: "runner_output", EventData: map[string]any{"msg": "The job was canceled."}, Stdout: "The job was canceled."}, "The job was canceled."},
		{"cancel notice without event data", models.AnsibleJobEvent{Event: "runner_output", Stdout: logarchive.JobCancelMarker}, logarchive.JobCancelMarker},
		{"cancel notice inside a line", models.AnsibleJobEvent{Event: "runner_output", Stdout: logarchive.JobCancelMarker + " canary"}, undecodedOutput},
		{"undecoded line", models.AnsibleJobEvent{Event: "runner_output", Stdout: `{"_event":"v2_runner_on_ok","result":{"private":"canary"`}, undecodedOutput},
		{"empty row", models.AnsibleJobEvent{Event: "runner_output"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := eventTaskOutput(&tc.event); got != tc.want {
				t.Errorf("task output = %q, want %q", got, tc.want)
			}
		})
	}
}
