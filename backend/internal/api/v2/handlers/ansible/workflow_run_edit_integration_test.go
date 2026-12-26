// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// AC-06: edits made through the API while a run is in flight change nothing for that run.
func TestWorkflowRun_EditsDuringARunDoNotReachIt(t *testing.T) {
	f := setupRunControl(t)
	w := f.newWorkflow(t)
	first, second, third := f.templateNode(t, w, "first", "one"), f.templateNode(t, w, "second", "two"), f.templateNode(t, w, "third", "three")
	f.newEdge(t, w, first, second)
	toThird := f.newEdge(t, w, second, third)
	run := f.launch(t, w)

	f.call(t, f.admin, http.MethodPatch, "/ansible/workflow-nodes/"+second,
		workflowDocument(t, "ansible-workflow-nodes", map[string]any{"limit": "changed"}, nil), http.StatusOK)
	f.call(t, f.admin, http.MethodDelete, "/ansible/workflow-edges/"+toThird, "", http.StatusNoContent)
	f.call(t, f.admin, http.MethodDelete, "/ansible/workflow-nodes/"+third, "", http.StatusNoContent)
	f.templateNode(t, w, "fourth", "four")

	var limits []string
	for range 3 {
		jobs := f.jobsOf(t, run)
		if len(jobs) != len(limits)+1 {
			t.Fatalf("the run has started %d jobs after %d ended, want one more", len(jobs), len(limits))
		}
		job := jobs[len(jobs)-1]
		limits = append(limits, job.Limit)
		f.succeed(t, job.ID)
	}
	if want := []string{"one", "two", "three"}; !slices.Equal(limits, want) {
		t.Errorf("the run's jobs were limited to %v, want %v", limits, want)
	}
	if got := f.jobsOf(t, run); len(got) != 3 {
		t.Errorf("the run started %d jobs, want 3", len(got))
	}
	if got := f.runStatus(t, run); got != models.WorkflowRunSuccessful {
		t.Errorf("the run is %q, want successful", got)
	}
}
