// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

// The job resource shows the limit that applies to the job (#1618, D1, D4): for a job that waits, the
// maximum of now when it was launched with more; for one that runs or ended, what its row says.
func TestJobResource_ShowsTheAppliedLimit(t *testing.T) {
	t.Setenv(settings.EnvRunTimeoutDefault, "")
	t.Setenv(settings.EnvRunTimeoutMax, "86400")
	for _, c := range []struct {
		name        string
		status      models.AnsibleJobStatus
		seconds     int
		level       string
		wantSeconds int
		wantLevel   string
	}{
		{"waiting, above the maximum", models.AnsibleJobStatusPending, 172800, "project", 86400, "maximum"},
		{"waiting, stored none", models.AnsibleJobStatusPending, 0, "", 7200, ""},
		{"running, stored none", models.AnsibleJobStatusRunning, 0, "", 7200, ""},
		{"running, claimed above the maximum of now", models.AnsibleJobStatusRunning, 172800, "", 172800, ""},
		{"ended, stored none", models.AnsibleJobStatusSuccessful, 0, "", 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			job := &models.AnsibleJob{ID: uuid.New(), Status: c.status, TimeoutSeconds: c.seconds, TimeoutLevel: c.level}
			level := (&jobReader{}).timeoutLevel(job)
			got := formatJobResponse(job, variableSetReads{}, level).Attributes
			if got.TimeoutSeconds != c.wantSeconds || got.TimeoutLevel != c.wantLevel {
				t.Errorf("the job shows %d seconds from %q, want %d from %q", got.TimeoutSeconds, got.TimeoutLevel, c.wantSeconds, c.wantLevel)
			}
		})
	}
}
