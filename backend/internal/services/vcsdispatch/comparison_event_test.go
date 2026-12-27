// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsdispatch

import (
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestComparisonEventMessages(t *testing.T) {
	for _, tc := range []struct {
		name, status, result, wantStatus, wantMessage string
		counts                                        models.ComparisonEventCounts
		total                                         int
	}{
		{"every rule missed", "dispatched", "complete", "ignored", "No workspace, playbook or inventory tracks the changed files", models.ComparisonEventCounts{NoMatch: 2}, 2},
		{"ineligible beside miss", "dispatched", "complete", "ignored", "1 ineligible", models.ComparisonEventCounts{NoMatch: 1, Ineligible: 1}, 2},
		{"failed start", "dispatched", "not_needed", "failed", "1 failed", models.ComparisonEventCounts{Failed: 1}, 1},
		{"branch deleted", "void", "unknown", "ignored", "The branch was deleted.", models.ComparisonEventCounts{Cancelled: 2}, 2},
		{"work started before deletion", "void", "complete", "success", "1 started, 0 existing", models.ComparisonEventCounts{Started: 1, Cancelled: 1}, 2},
		{"existing work", "dispatched", "unknown", "success", "0 started, 1 existing", models.ComparisonEventCounts{Existing: 1}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := &models.VCSComparison{Status: tc.status, Result: tc.result}
			summary := &models.ComparisonEventSummary{Result: tc.result, Counts: tc.counts}
			status, message := comparisonEventMessage(row, summary, &Reached{}, tc.total)
			if status != tc.wantStatus || !strings.Contains(message, tc.wantMessage) {
				t.Fatalf("event = %s %q, want %s containing %q", status, message, tc.wantStatus, tc.wantMessage)
			}
			if tc.status == "void" && summary.Result != "" {
				t.Fatalf("a deleted branch still announced %q as its file comparison", summary.Result)
			}
		})
	}
}
