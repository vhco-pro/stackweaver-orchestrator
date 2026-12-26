// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The actions on a workflow run, through the router the server mounts: the organization wall places them
// by the run, and a token acts with its own scope, never with its owner's permissions.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// seedWorkflowRun stores a workflow of the project P with one approval, and a run of it with the status.
func seedWorkflowRun(t *testing.T, f *scopedTokensFixture, status string) (runID string) {
	t.Helper()
	workflow := models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: f.project.ID, Name: "scoped-" + uuid.NewString()[:8], AllowSimultaneous: true}
	node := models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "gate"}
	started := time.Now()
	run := models.AnsibleWorkflowJob{ID: uuid.New(), WorkflowID: workflow.ID, Name: "scoped", Status: status, StartedAt: &started}
	step := models.AnsibleWorkflowNodeJob{ID: uuid.New(), WorkflowJobID: run.ID, Status: models.WorkflowNodeJobRunning, StartedAt: &started}
	step.CopyNode(&node)
	for _, row := range []any{&workflow, &node, &run, &step} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return run.ID.String()
}

// AC-14: a token of the workflow's project that may execute cancels and relaunches a run. One that may only
// read it, one of another project and one of another organization may not, though their owner may.
func TestScopedTokens_WorkflowRunActions(t *testing.T) {
	f := setupScopedTokens(t)
	for _, action := range []struct {
		name, status string // the status of the run it acts on
		success      int
	}{
		{"cancel", models.WorkflowRunRunning, http.StatusOK},
		{"relaunch", models.WorkflowRunSuccessful, http.StatusCreated},
	} {
		for _, tc := range []struct {
			name, token string
			want        int
		}{
			{"a write token of the project", f.scopedKey(t, "project:"+f.project.ID.String()+":write"), action.success},
			{"a read token of the project", f.scopedKey(t, "project:"+f.project.ID.String()+":read"), http.StatusForbidden},
			{"a write token of another project", f.scopedKey(t, "project:"+f.other.ID.String()+":write"), http.StatusForbidden},
			{"a token of another organization", otherOrgToken(t, f), http.StatusNotFound},
		} {
			t.Run(action.name+" with "+tc.name, func(t *testing.T) {
				run := seedWorkflowRun(t, f, action.status)
				if rec := f.do(t, tc.token, http.MethodPost, "/api/v2/ansible/workflow-jobs/"+run+"/actions/"+action.name, nil); rec.Code != tc.want {
					t.Fatalf("answered %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
				}
				var acted int64
				if err := f.h.db.Model(&models.AnsibleWorkflowJob{}).
					Where("(id = ? AND cancel_requested_at IS NOT NULL) OR relaunched_from_id = ?", run, run).Count(&acted).Error; err != nil {
					t.Fatal(err)
				}
				if done := acted == 1; done != (tc.want == action.success) {
					t.Errorf("the run was acted on: %t after a %d", done, tc.want)
				}
			})
		}
	}
}
