// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// One slice of a workflow step is admitted, then the pool stops letting the project use it (#1377).
// The other slice is refused, its template's channel gets the failure, and the admitted slice keeps its
// artifacts. Once that slice has ended the step has failed, and the run goes on along its failure edge.
func TestPoolAdmission_RefusedSliceFailsItsWorkflowStep(t *testing.T) {
	t.Setenv("STACKWEAVER_ANSIBLE_NOTIFICATIONS_ALLOW_PRIVATE", "true") // the receiver listens on loopback
	f := setupJobVariablesRun(t)
	for _, name := range []string{"web-1", "web-2"} {
		host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: name, Hostname: name, Enabled: true}
		f.create(t, host, func() { f.db.Delete(&models.AnsibleInventoryHost{}, "id = ?", host.ID) })
	}
	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{"job_slice_count": 2})

	workflow := f.workflow(t, "{}")
	var deploy models.AnsibleWorkflowNode
	if err := f.db.Take(&deploy, "workflow_id = ?", workflow).Error; err != nil {
		t.Fatal(err)
	}
	after := map[models.WorkflowEdgeCondition]*models.AnsibleWorkflowNode{}
	for _, condition := range []models.WorkflowEdgeCondition{models.WorkflowEdgeOnFailure, models.WorkflowEdgeOnSuccess} {
		node := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow, NodeType: models.WorkflowNodeTypeApproval, Identifier: string(condition)}
		edge := &models.AnsibleWorkflowEdge{ID: uuid.New(), WorkflowID: workflow, SourceNodeID: deploy.ID, TargetNodeID: node.ID, Condition: condition}
		f.create(t, node, func() { f.db.Delete(&models.AnsibleWorkflowNode{}, "id = ?", node.ID) })
		f.create(t, edge, func() { f.db.Delete(&models.AnsibleWorkflowEdge{}, "id = ?", edge.ID) })
		after[condition] = node
	}
	run, err := f.engine.LaunchWorkflow(t.Context(), workflow, &f.ada, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := func(node uuid.UUID) models.AnsibleWorkflowNodeJob {
		t.Helper()
		var got models.AnsibleWorkflowNodeJob
		if err := f.db.Take(&got, "workflow_job_id = ? AND node_id = ?", run.ID, node).Error; err != nil {
			t.Fatal(err)
		}
		return got
	}
	launched := step(deploy.ID).LaunchedJobIDs
	if len(launched) != 2 {
		t.Fatalf("the step launched %d jobs, want 2 slices", len(launched))
	}
	admitted, refused := launched[0], launched[1]
	start := func(id uuid.UUID, key string, runner *models.Runner) {
		t.Helper()
		rec := runnerDo(t, f.runner, key, http.MethodPost, "/api/v2/runner/jobs/"+id.String()+"/start", runnercontract.JobStartRequest{RunnerID: runner.ID.String()})
		if rec.Code != http.StatusOK {
			t.Fatalf("starting %s as %s: %d %s", id, key, rec.Code, rec.Body)
		}
	}
	start(admitted, "a1", f.runnerA1)
	if code, _ := f.mintJobToken(t, f.runner, f.keyring, "a1", admitted.String(), "admitted"); code != http.StatusOK {
		t.Fatalf("the first slice's token = %d", code)
	}

	f.set(t, &models.AgentPool{}, f.poolA, map[string]any{"organization_scoped": false})
	if err := f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ? AND project_id = ?", f.poolA, f.projectA).Error; err != nil {
		t.Fatal(err)
	}
	start(refused, "a2", f.runnerA2)
	if code, _ := f.mintJobToken(t, f.runner, f.keyring, "a2", refused.String(), "refused"); code == http.StatusOK {
		t.Fatal("the second slice got a job token from a pool that no longer allows its project")
	}
	job := f.job(t, "id = ?", refused)
	if job.Status != models.AnsibleJobStatusFailed || !strings.Contains(job.ErrorMessage, "no longer allows project") {
		t.Fatalf("the refused slice is %s with %q", job.Status, job.ErrorMessage)
	}
	if message := f.endMessageOf(t, refused); !strings.Contains(message, `"failure"`) || !strings.Contains(message, refused.String()) {
		t.Errorf("the template's channel got %s, want the failure of the refused slice", message)
	}

	f.artifacts(t, admitted, "admitted")
	f.engine.ProcessRunningWorkflows(t.Context())
	if got := step(deploy.ID).Status; got != models.WorkflowNodeJobRunning {
		t.Errorf("the step is %s while a slice runs, want running", got)
	}
	f.set(t, &models.AnsibleJob{}, admitted, map[string]any{"status": models.AnsibleJobStatusSuccessful, "finished_at": time.Now()})
	f.engine.ProcessRunningWorkflows(t.Context())
	if got := step(deploy.ID).Status; got != models.WorkflowNodeJobFailed {
		t.Errorf("the step is %s, want failed", got)
	}
	f.engine.ProcessRunningWorkflows(t.Context())
	if got := step(after[models.WorkflowEdgeOnFailure].ID).Status; got != models.WorkflowNodeJobRunning {
		t.Errorf("the approval on the failure edge is %s, want it started", got)
	}
	if got := step(after[models.WorkflowEdgeOnSuccess].ID).Status; got != models.WorkflowNodeJobSkipped {
		t.Errorf("the approval on the success edge is %s, want skipped", got)
	}
}
