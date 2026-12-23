// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A credential set the one-per-type rule refuses is refused where the caller names it: nothing is
// stored, and a job never starts with two machine credentials of which it can use one (C-02).
func TestCredentialSet_TwoMachineCredentialsAreRefused(t *testing.T) {
	f := setupNeighbourScope(t)
	var org models.Organization
	if err := f.db.First(&org, "name = ?", f.orgName).Error; err != nil {
		t.Fatal(err)
	}
	second := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "nbref-machine-" + uuid.NewString()[:8], Type: models.CredentialTypeMachineSSH}
	if err := f.db.Create(second).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleCredential{}, "id = ?", second.ID) })
	pair := []string{f.sshCred, second.ID.String()}

	t.Run("a job template", func(t *testing.T) {
		attributes := neighbourName()
		code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/job-templates",
			neighbourDocument(t, "ansible-job-templates", attributes, f.own("", ""), pair))
		if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "already attached") {
			t.Errorf("status = %d (%s), want 422 naming the conflict", code, body)
		}
		var stored int64
		if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("project_id = ? AND name = ?", f.projectID, attributes["name"]).Count(&stored).Error; err != nil || stored != 0 {
			t.Errorf("the refused create left %d template(s) (%v), want none", stored, err)
		}
	})
	t.Run("a job launch", func(t *testing.T) {
		code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
			neighbourDocument(t, "ansible-jobs", neighbourName(), f.own("", ""), pair))
		if code != http.StatusBadRequest || !strings.Contains(string(body), "already attached") {
			t.Errorf("status = %d (%s), want 400 naming the conflict", code, body)
		}
	})
	t.Run("a template that already holds both still launches", func(t *testing.T) {
		for _, id := range pair {
			f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, id)
		}
		defer f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		code, body := f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", "")
		created := createdResource(t, code, body)
		// The credential goes before the fixture's jobs do.
		f.exec(t, "DELETE FROM ansible_job_credentials WHERE ansible_job_id = ?", created.ID)
	})
}
