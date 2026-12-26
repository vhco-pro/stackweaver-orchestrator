// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// AC-08: a workflow with a pending or running run is not deleted, and one with ended runs is, with them.
func TestWorkflowDelete_AnActiveRunRefusesIt(t *testing.T) {
	for _, status := range []string{models.WorkflowRunPending, models.WorkflowRunRunning} {
		t.Run(status, func(t *testing.T) {
			f := setupRunControl(t)
			w := f.newWorkflow(t)
			f.approvalNode(t, w, "gate")
			run := f.launch(t, w)
			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", run).Update("status", status).Error)

			f.call(t, f.admin, http.MethodDelete, "/ansible/workflows/"+w, "", http.StatusConflict)
			if doc, steps := f.readRun(t, f.admin, run); text(doc.Attributes["status"]) != status || len(steps) != 1 {
				t.Errorf("the refused delete left the run %s with %d steps, want %s with 1", doc.Attributes["status"], len(steps), status)
			}

			f.must(t, f.db.Model(&models.AnsibleWorkflowJob{}).Where("id = ?", run).Update("status", models.WorkflowRunSuccessful).Error)
			f.call(t, f.admin, http.MethodDelete, "/ansible/workflows/"+w, "", http.StatusNoContent)
			f.call(t, f.admin, http.MethodGet, "/ansible/workflow-jobs/"+run, "", http.StatusNotFound)
		})
	}
}

// AC-08: of a delete and a launch that race, the one that gets the workflow's lock first wins.
func TestWorkflowDelete_ThatRacesALaunch(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		deleteFirst          bool
		wantDelete, wantCode int
	}{
		{"the delete first", true, http.StatusNoContent, http.StatusNotFound},
		{"the launch first", false, http.StatusConflict, http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupRunControl(t)
			w := f.newWorkflow(t)
			f.approvalNode(t, w, "gate")
			var deleted, launched int
			remove := func() {
				deleted, _ = storedAsSentCall(t, f.router, http.MethodDelete, "/api/v2/ansible/workflows/"+w, f.admin, "")
			}
			launch := func() {
				launched, _ = storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/ansible/workflows/"+w+"/launch", f.admin, "")
			}
			if tc.deleteFirst {
				f.inLockOrder(t, w, remove, launch)
			} else {
				f.inLockOrder(t, w, launch, remove)
			}
			if deleted != tc.wantDelete || launched != tc.wantCode {
				t.Errorf("the delete answered %d and the launch %d, want %d and %d", deleted, launched, tc.wantDelete, tc.wantCode)
			}
			wantRuns := int64(1)
			if tc.deleteFirst {
				wantRuns = 0
			}
			if got := f.count(t, &models.AnsibleWorkflowJob{}, "workflow_id = ?", w); got != wantRuns {
				t.Errorf("%d runs are stored, want %d", got, wantRuns)
			}
		})
	}
}
