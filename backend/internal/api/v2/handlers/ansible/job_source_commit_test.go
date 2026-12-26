// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestJobResourceReportsItsSourceCommit (playbook detail redesign, AC-12): the job resource, which
// the job detail and every job list render, carries source-commit, empty for an ad hoc job.
func TestJobResourceReportsItsSourceCommit(t *testing.T) {
	for _, tc := range []struct{ name, commit string }{{"template job", "4f2c9e1"}, {"ad hoc job", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(formatJobResponse(&models.AnsibleJob{ID: uuid.New(), SourceCommit: tc.commit}, variableSetReads{}, ""))
			if err != nil {
				t.Fatal(err)
			}
			if want := `"source-commit":"` + tc.commit + `"`; !strings.Contains(string(raw), want) {
				t.Errorf("the job resource has no %s: %s", want, raw)
			}
		})
	}
}
