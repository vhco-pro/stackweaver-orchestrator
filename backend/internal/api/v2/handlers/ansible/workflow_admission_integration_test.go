// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// What a launch decided about its variables and a template's credentials holds for a step that starts
// later: a credential the template gained meanwhile is not used with variables whose sender may not use
// credentials.
func TestWorkflowLaunch_ItsCredentialDecisionHoldsForALaterStep(t *testing.T) {
	restricted, plain := map[string]any{"ansible_user": "deploy"}, map[string]any{"release": "1.2"}
	f := setupRunControl(t)
	editor := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ManageAnsibleJobs: true}, "")
	withCredentials := f.newMember(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ManageAnsibleJobs: true, ReadAnsibleCredentials: true}, "")
	credential := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.orgID, Name: "admission-" + uuid.NewString()[:8], Type: models.CredentialTypeSSH}
	f.must(t, f.db.Create(credential).Error)
	detach := func() {
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_credential_id = ?", credential.ID)
	}
	t.Cleanup(func() {
		detach()
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_credential_id = ?", credential.ID)
		f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{})
	})
	f.must(t, f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("allow_simultaneous", true).Error)

	for _, tc := range []struct {
		name     string
		user     uuid.UUID
		vars     map[string]any
		attached bool // a credential is attached while the step waits
		refused  bool
	}{
		{"variables sent without credential use", editor, restricted, true, true},
		{"the same without a new credential", editor, restricted, false, false},
		{"ordinary variables", editor, plain, true, false},
		{"variables sent with credential use", withCredentials, restricted, true, false},
	} {
		for _, relaunched := range []bool{false, true} {
			name := tc.name
			if relaunched {
				name += ", relaunched"
			}
			t.Run(name, func(t *testing.T) {
				detach()
				workflow := f.newWorkflow(t)
				f.patchWorkflow(t, workflow, map[string]any{"ask-variables-on-launch": true})
				f.newEdge(t, workflow, f.approvalNode(t, workflow, "gate"), f.templateNode(t, workflow, "play", ""))
				run := ""
				if relaunched { // of a run by a caller who may use credentials
					original := f.launchWith(t, f.admin, workflow, tc.vars)
					f.approve(t, original, "gate")
					f.succeed(t, f.jobsOf(t, original)[0].ID)
					run = createdResource(t, http.StatusCreated, f.relaunch(t, tc.user, original, http.StatusCreated)).ID
				} else {
					run = f.launchWith(t, tc.user, workflow, tc.vars)
				}
				if tc.attached {
					f.must(t, f.db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, credential.ID).Error)
				}
				f.approve(t, run, "gate")

				_, steps := f.readRun(t, f.admin, run)
				status, reason := text(steps["play"].Attributes["status"]), text(steps["play"].Attributes["status-reason"])
				want, wantReason, wantJobs := "running", "", 1
				if tc.refused {
					want, wantReason, wantJobs = "failed", "the job template now holds credentials, which the launch may not use with the variables it sent", 0
				}
				if jobs := len(f.jobsOf(t, run)); status != want || reason != wantReason || jobs != wantJobs {
					t.Errorf("the step is %q for %q with %d jobs, want %q for %q with %d", status, reason, jobs, want, wantReason, wantJobs)
				}
			})
		}
	}
}
