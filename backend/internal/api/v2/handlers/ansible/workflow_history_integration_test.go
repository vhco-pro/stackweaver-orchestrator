// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// AC-07: a finished and a running run keep every step after its node is gone, and a step whose turn
// comes after its template was deleted fails with that reason.
func TestWorkflowRun_KeepsItsStepsWhenTheirNodesAreDeleted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(t *testing.T, f *runControlFixture, nodes []string)
		// What the delete removes: the nodes, the template the last step runs, and the template's jobs.
		nodesGone, templateGone, jobsGone bool
	}{
		{"the nodes themselves", func(t *testing.T, f *runControlFixture, nodes []string) {
			for _, id := range nodes {
				f.call(t, f.admin, http.MethodDelete, "/ansible/workflow-nodes/"+id, "", http.StatusNoContent)
			}
		}, true, false, false},
		{"the row of their job template", func(t *testing.T, f *runControlFixture, _ []string) {
			f.must(t, repository.NewAnsibleJobTemplateRepository(f.db).Delete(uuid.MustParse(f.template)))
		}, false, true, false},
		{"their job template, with its jobs", func(t *testing.T, f *runControlFixture, _ []string) {
			f.call(t, f.admin, http.MethodDelete, "/ansible/job-templates/"+f.template, "", http.StatusNoContent)
		}, false, true, true},
		{"their playbook", func(t *testing.T, f *runControlFixture, _ []string) {
			var template models.AnsibleJobTemplate
			f.must(t, f.db.First(&template, "id = ?", f.template).Error)
			f.must(t, repository.NewAnsiblePlaybookRepository(f.db).ForceDelete(template.PlaybookID))
		}, true, true, true},
		{"their inventory", func(t *testing.T, f *runControlFixture, _ []string) {
			f.must(t, repository.NewAnsibleInventoryRepository(f.db).ForceDelete(uuid.MustParse(f.inventory)))
		}, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupRunControl(t)
			w := f.newWorkflow(t)
			done, gate, later := f.templateNode(t, w, "done", ""), f.approvalNode(t, w, "gate"), f.templateNode(t, w, "later", "")
			f.newEdge(t, w, gate, later)

			finished := f.launch(t, w)
			f.succeed(t, f.jobsOf(t, finished)[0].ID)
			f.approve(t, finished, "gate")
			f.succeed(t, f.jobsOf(t, finished)[1].ID)
			running := f.launch(t, w)
			f.succeed(t, f.jobsOf(t, running)[0].ID)
			ran := f.jobsOf(t, finished)
			jobs := map[string]string{ // the job each step started
				finished + "done": ran[0].ID.String(), finished + "later": ran[1].ID.String(), running + "done": f.jobsOf(t, running)[0].ID.String(),
			}
			wantLinks := func(when string) {
				t.Helper()
				for _, run := range []string{finished, running} {
					_, steps := f.readRun(t, f.admin, run)
					for identifier, step := range steps {
						if got := related(t, step, "job"); got != jobs[run+identifier] {
							t.Errorf("%s the delete step %q links the job %q, want %q", when, identifier, got, jobs[run+identifier])
						}
					}
				}
			}
			wantLinks("before")

			tc.remove(t, f, []string{done, later})
			if tc.jobsGone {
				clear(jobs)
			}
			wantLinks("after")

			for run, statuses := range map[string]map[string]string{
				finished: {"done": "successful", "gate": "successful", "later": "successful"},
				running:  {"done": "successful", "gate": "running", "later": "waiting"},
			} {
				_, steps := f.readRun(t, f.admin, run)
				for identifier, status := range statuses {
					step, ok := steps[identifier]
					if !ok {
						t.Fatalf("run %s lists no step %q", run, identifier)
					}
					if got := text(step.Attributes["status"]); got != status {
						t.Errorf("step %q is %q, want %q", identifier, got, status)
					}
					wantType := "job_template"
					if identifier == "gate" {
						wantType = "approval"
					}
					if got := text(step.Attributes["node-type"]); got != wantType {
						t.Errorf("step %q has the type %q, want %q", identifier, got, wantType)
					}
					if gone := related(t, step, "node") == ""; gone != (tc.nodesGone && identifier != "gate") {
						t.Errorf("step %q names no node: %t", identifier, gone)
					}
				}
			}

			f.approve(t, running, "gate")
			_, steps := f.readRun(t, f.admin, running)
			status, reason := text(steps["later"].Attributes["status"]), text(steps["later"].Attributes["status-reason"])
			switch {
			case tc.templateGone && (status != "failed" || reason != "the job template was deleted"):
				t.Errorf("the step whose template is gone is %q for %q", status, reason)
			case !tc.templateGone && status != "running":
				t.Errorf("the step whose node is gone is %q for %q, want running", status, reason)
			}
			if tc.templateGone && f.runStatus(t, running) != models.WorkflowRunFailed {
				t.Errorf("the run is %q, want failed", f.runStatus(t, running))
			}
		})
	}
}
