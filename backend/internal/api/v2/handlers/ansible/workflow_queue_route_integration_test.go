// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// heldWorkflow is a workflow whose first run waits for an approval, and that run.
func (f *runControlFixture) heldWorkflow(t *testing.T) (workflowID, runID string) {
	t.Helper()
	workflowID = f.newWorkflow(t)
	f.approvalNode(t, workflowID, "gate")
	return workflowID, f.launch(t, workflowID)
}

// AC-09: a launch behind an active run is queued with its copy of the graph and starts nothing.
func TestWorkflowQueue_ALaunchBehindARunIsQueued(t *testing.T) {
	f := setupRunControl(t)
	workflow, held := f.heldWorkflow(t)
	answer := createdResource(t, http.StatusCreated, f.call(t, f.admin, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", "", http.StatusCreated))
	if got := answer.Attributes["status"]; got != models.WorkflowRunPending {
		t.Fatalf("the launch answered a run that is %v, want pending", got)
	}
	f.handler.engine.ProcessRunningWorkflows(t.Context())
	run, steps := f.readRun(t, f.admin, answer.ID)
	if status, started := text(run.Attributes["status"]), string(run.Attributes["started-at"]); status != models.WorkflowRunPending || started != "null" {
		t.Errorf("after a tick the queued run is %q, started at %s; want pending and not started", status, started)
	}
	gate, ok := steps["gate"]
	if !ok || len(steps) != 1 || text(gate.Attributes["status"]) != string(models.WorkflowNodeJobPending) || string(gate.Attributes["started-at"]) != "null" {
		t.Errorf("the queued run's steps are %+v, want its copy of the gate, not started", steps)
	}
	if got := f.runStatus(t, held); got != models.WorkflowRunRunning {
		t.Errorf("the run ahead is %q, want running", got)
	}
}

// AC-10: a workflow holds 20 pending runs, and of two launches that compete for the last place one
// gets it.
func TestWorkflowQueue_HoldsTwentyRuns(t *testing.T) {
	f := setupRunControl(t)
	workflow, _ := f.heldWorkflow(t)
	for range 19 {
		f.launch(t, workflow)
	}
	codes, answers := make([]int, 2), make([]string, 2)
	launch := func(i int) func() {
		return func() {
			code, answer := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/ansible/workflows/"+workflow+"/launch", f.admin, "")
			codes[i], answers[i] = code, string(answer)
		}
	}
	f.inLockOrder(t, workflow, launch(0), launch(1))
	if want := []int{http.StatusCreated, http.StatusConflict}; !slices.Equal(codes, want) {
		t.Fatalf("two launches at 19 pending runs answered %v %q, want %v", codes, answers, want)
	}
	for what, answer := range map[string]string{
		"the launch that lost the last place": answers[1],
		"a launch at 20 pending runs":         string(f.call(t, f.admin, http.MethodPost, "/ansible/workflows/"+workflow+"/launch", "", http.StatusConflict)),
	} {
		if !strings.Contains(answer, "20 runs waiting") {
			t.Errorf("%s answered %s, want it to say that 20 runs wait", what, answer)
		}
	}
	var pending int64
	f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("workflow_id = ? AND status = ?", workflow, models.WorkflowRunPending).Count(&pending).Error)
	if pending != 20 {
		t.Errorf("the workflow holds %d pending runs, want 20", pending)
	}
}
