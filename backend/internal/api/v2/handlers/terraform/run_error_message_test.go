// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// With protected plan delivery on, a run's error-message is replaced by a generic line, because an
// executor's error can carry private diagnostics. An error the server wrote itself carries none,
// and saying why the run stopped is what lets its reader act on it, so it stays readable.
func TestFormatRunResponse_ProtectedDeliveryKeepsServerErrors(t *testing.T) {
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "true")
	const changed = "The workspace's repository changed after this run was requested."
	const generic = "Execution failed. Private diagnostics are available to authorized readers."
	for msg, want := range map[string]string{
		changed:                             changed,
		models.RunErrorUnreadEmptyApplyPlan: models.RunErrorUnreadEmptyApplyPlan,
		"provider said: secret value s3cr3t leaked": generic,
	} {
		run := &models.Run{ID: "run-err", WorkspaceID: "ws-err", Status: models.RunStatusErrored, ErrorMessage: msg}
		if got := formatRunResponse(run, nil, nil, nil, nil).Attributes.ErrorMessage; got != want {
			t.Errorf("error %q reads %q, want %q", msg, got, want)
		}
	}
}
