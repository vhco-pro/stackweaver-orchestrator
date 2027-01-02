// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Changing what a job template's credentials are used with takes credential read, like naming a
// credential does. Someone with template write alone may still edit the rest of the template, and
// may change all of it when the same edit empties the credential set. Naming another inventory or
// playbook takes read on it.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestCredentialUse_TemplateEdit|TestTemplateEdit_'

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// assertCredentialUseRefused requires the refusal a caller gets who may not use credentials in the
// project, not any other 403.
func assertCredentialUseRefused(t *testing.T, what string, code int, body []byte) {
	t.Helper()
	if code != http.StatusForbidden || !bytes.Contains(body, []byte("You do not have permission to use credentials in this project")) {
		t.Errorf("%s = %d, want the credential use refusal (%s)", what, code, body)
	}
}

// templateEditor is template write with read on the inventories and playbooks an edit may name, and
// no credential read.
func templateEditor() *models.TeamOrganizationAccess {
	return &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ReadAnsibleInventories: true, ReadAnsiblePlaybooks: true}
}

func TestCredentialUse_TemplateEditKeepingItsCredentials(t *testing.T) {
	f := setupCredentialUse(t)
	template := "/api/v2/ansible/job-templates/" + f.template.String()
	patch := func(attrs map[string]any, toOne map[string]string, creds []string) (int, []byte) {
		if attrs == nil {
			attrs = map[string]any{}
		}
		return f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates", attrs, toOne, creds))
	}
	stored := func(t *testing.T) models.AnsibleJobTemplate {
		t.Helper()
		var tmpl models.AnsibleJobTemplate
		if err := f.db.First(&tmpl, "id = ?", f.template).Error; err != nil {
			t.Fatal(err)
		}
		return tmpl
	}
	held := func(t *testing.T) int64 {
		t.Helper()
		return f.rows(t, "SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
	}
	hold := func(t *testing.T) {
		t.Helper()
		f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	}

	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.org, Name: "tmpluse-" + uuid.NewString()[:8], Kind: models.RunImageKindAnsible, Image: "registry.example.test/ee:1"}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "tmpluse-" + uuid.NewString()[:8], OrganizationScoped: true}
	original := stored(t)
	// Registered before the rows exist, so a seed that fails half way leaves nothing behind.
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{"run_image_id": nil, "agent_pool_id": nil})
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
	})
	for _, row := range []any{image, pool} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	reset := func(t *testing.T) {
		t.Helper()
		if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{
			"inventory_id": original.InventoryID, "playbook_id": original.PlaybookID, "run_image_id": nil, "agent_pool_id": nil,
			"extra_vars": models.InventoryVariables{"release": "1.2"},
		}).Error; err != nil {
			t.Fatal(err)
		}
		hold(t)
	}
	unchanged := func(t *testing.T, what string) {
		t.Helper()
		s := stored(t)
		if s.InventoryID != original.InventoryID || s.PlaybookID != original.PlaybookID || s.RunImageID != nil || s.AgentPoolID != nil ||
			len(s.ExtraVars) != 1 || s.ExtraVars["release"] != "1.2" {
			t.Errorf("%s left inventory %s, playbook %s, run image %v, pool %v, variables %v", what, s.InventoryID, s.PlaybookID, s.RunImageID, s.AgentPoolID, s.ExtraVars)
		}
		if n := held(t); n != 1 {
			t.Errorf("%s left %d credentials, want 1", what, n)
		}
	}

	// Each is one change of what the template's credentials are used with.
	changes := []struct {
		name    string
		attrs   map[string]any
		toOne   map[string]string
		applied func(models.AnsibleJobTemplate) bool
	}{
		{"another inventory", nil, map[string]string{"inventory": f.inventory2}, func(s models.AnsibleJobTemplate) bool { return s.InventoryID.String() == f.inventory2 }},
		{"another playbook", nil, map[string]string{"playbook": f.playbook2}, func(s models.AnsibleJobTemplate) bool { return s.PlaybookID.String() == f.playbook2 }},
		{"a run image", map[string]any{"run-image-id": image.ID.String()}, nil, func(s models.AnsibleJobTemplate) bool { return s.RunImageID != nil && *s.RunImageID == image.ID }},
		{"an agent pool", nil, map[string]string{"agent-pool": pool.ID.String()}, func(s models.AnsibleJobTemplate) bool { return s.AgentPoolID != nil && *s.AgentPoolID == pool.ID }},
		{"other variables", map[string]any{"extra-vars": map[string]any{"release": "1.2", "target": "elsewhere"}}, nil, func(s models.AnsibleJobTemplate) bool { return s.ExtraVars["target"] == "elsewhere" }},
		{"no variables", map[string]any{"extra-vars": map[string]any{}}, nil, func(s models.AnsibleJobTemplate) bool { return len(s.ExtraVars) == 0 }},
	}
	for _, change := range changes {
		t.Run(change.name, func(t *testing.T) {
			reset(t)
			f.grant(t, templateEditor(), nil)
			code, body := patch(change.attrs, change.toOne, nil)
			assertCredentialUseRefused(t, change.name+" without credential read", code, body)
			unchanged(t, "the refused edit")

			// The same change in an edit that names the set it keeps is still a change.
			code, body = patch(change.attrs, change.toOne, []string{f.sshCred})
			assertCredentialUseRefused(t, change.name+" in an edit that names the kept set", code, body)
			unchanged(t, "the refused edit naming the set")

			// An edit that empties the set may change it.
			code, body = patch(change.attrs, change.toOne, []string{})
			assertStatus(t, change.name+" in an edit that empties the set", code, body, http.StatusOK)
			if s := stored(t); !change.applied(s) || held(t) != 0 {
				t.Errorf("after emptying the set: applied %t, %d credentials", change.applied(s), held(t))
			}

			reset(t)
			f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
			code, body = patch(change.attrs, change.toOne, nil)
			assertStatus(t, change.name+" with credential read", code, body, http.StatusOK)
			if s := stored(t); !change.applied(s) || held(t) != 1 {
				t.Errorf("with credential read: applied %t, %d credentials", change.applied(s), held(t))
			}
		})
	}

	t.Run("what stays editable", func(t *testing.T) {
		reset(t)
		f.grant(t, templateEditor(), nil)
		// A client sends the whole form: the stored values again, beside what it edits.
		code, body := patch(
			map[string]any{"description": "edited", "limit": "web", "verbosity": 2, "extra-vars": map[string]any{"release": "1.2"}, "run-image-id": ""},
			map[string]string{"inventory": f.inventoryID, "playbook": f.playbook}, []string{f.sshCred},
		)
		assertStatus(t, "the stored values again and other fields", code, body, http.StatusOK)
		unchanged(t, "the accepted edit")
		if s := stored(t); s.Description != "edited" || s.Limit != "web" || s.Verbosity != 2 {
			t.Errorf("the accepted edit stored description %q, limit %q, verbosity %d", s.Description, s.Limit, s.Verbosity)
		}

		// A null is no value: it changes nothing, where an empty object clears the variables.
		code, body = f.call(t, http.MethodPatch, template, `{"data":{"type":"ansible-job-templates","attributes":{"extra-vars":null}}}`)
		assertStatus(t, "variables sent as null", code, body, http.StatusOK)
		unchanged(t, "the edit with null variables")

		// A template that holds no credential is edited with template write alone.
		f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		code, body = patch(map[string]any{"extra-vars": map[string]any{"target": "elsewhere"}}, map[string]string{"inventory": f.inventory2}, nil)
		assertStatus(t, "a template without credentials", code, body, http.StatusOK)
	})

	t.Run("equivalent numbers stay editable", func(t *testing.T) {
		reset(t)
		f.exec(t, "UPDATE ansible_job_templates SET extra_vars = ?::jsonb WHERE id = ?",
			`{"values":[1e3,1.230e-5,9007199254740993]}`, f.template)
		f.grant(t, templateEditor(), nil)
		code, body := patch(map[string]any{
			"description": "same values",
			"extra-vars":  json.RawMessage(`{"values":[1e3,1.230e-5,9007199254740993]}`),
		}, nil, nil)
		assertStatus(t, "equivalent numbers in different notation", code, body, http.StatusOK)
		if s := stored(t); s.Description != "same values" || held(t) != 1 {
			t.Errorf("the edit stored description %q and kept %d credentials", s.Description, held(t))
		}

		code, body = patch(map[string]any{
			"extra-vars": json.RawMessage(`{"values":[1e3,1.230e-5,9007199254740992]}`),
		}, nil, nil)
		assertCredentialUseRefused(t, "a different large integer", code, body)
	})

	// Decided on the template as the edit finds it under its lock: a credential attached meanwhile
	// counts, and a set emptied meanwhile no longer does.
	t.Run("decided on the locked row", func(t *testing.T) {
		reset(t)
		f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		f.grant(t, templateEditor(), nil)
		elsewhere := map[string]string{"inventory": f.inventory2}

		var code int
		var body []byte
		holder := holdRow(t, f.db, "ansible_job_templates", f.template, "")
		if err := holder.tx.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred).Error; err != nil {
			t.Fatal(err)
		}
		done := inBackground(func() { code, body = patch(nil, elsewhere, nil) })
		holder.commitBehind(t, f.db, done)
		assertCredentialUseRefused(t, "another inventory for a template that got a credential meanwhile", code, body)
		unchanged(t, "the refused edit")

		holder = holdRow(t, f.db, "ansible_job_templates", f.template, "")
		if err := holder.tx.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template).Error; err != nil {
			t.Fatal(err)
		}
		done = inBackground(func() { code, body = patch(nil, elsewhere, nil) })
		holder.commitBehind(t, f.db, done)
		assertStatus(t, "another inventory for a template that lost its credentials meanwhile", code, body, http.StatusOK)
		if s := stored(t); s.InventoryID.String() != f.inventory2 {
			t.Errorf("inventory = %s, want the edit written", s.InventoryID)
		}
	})
}

// TestCredentialUse_TemplateBecomeAndWaitingJobs: turning on privilege escalation is a new use of a
// kept become password, and a job that has not finished keeps its credentials and takes the
// template's run image when it is placed, also after the template gave its credentials up. Its pool
// was stored on it at launch, so the template's pool is free to change.
func TestCredentialUse_TemplateBecomeAndWaitingJobs(t *testing.T) {
	f := setupCredentialUse(t)
	template := "/api/v2/ansible/job-templates/" + f.template.String()
	patch := func(attrs map[string]any, toOne map[string]string, creds []string) (int, []byte) {
		if attrs == nil {
			attrs = map[string]any{}
		}
		return f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates", attrs, toOne, creds))
	}
	hold := func(t *testing.T) {
		t.Helper()
		f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
		f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	}
	image := &models.RunImage{ID: uuid.New(), OrganizationID: f.org, Name: "tmplwait-" + uuid.NewString()[:8], Kind: models.RunImageKindAnsible, Image: "registry.example.test/ee:1"}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "tmplwait-" + uuid.NewString()[:8], OrganizationScoped: true}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{"run_image_id": nil, "agent_pool_id": nil, "become_enabled": false})
		f.db.Where("id = ?", image.ID).Delete(&models.RunImage{})
		f.db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
	})
	for _, row := range []any{image, pool} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	t.Run("privilege escalation", func(t *testing.T) {
		hold(t)
		f.grant(t, templateEditor(), nil)
		code, body := patch(map[string]any{"become-enabled": true}, nil, nil)
		assertCredentialUseRefused(t, "turning on privilege escalation without credential read", code, body)
		code, body = patch(map[string]any{"become-enabled": false}, nil, nil)
		assertStatus(t, "leaving privilege escalation off", code, body, http.StatusOK)
		code, body = patch(map[string]any{"become-enabled": true}, nil, []string{})
		assertStatus(t, "turning it on in an edit that empties the set", code, body, http.StatusOK)

		hold(t)
		// Already on: sent again with every save, and turning it off, are no new use.
		code, body = patch(map[string]any{"become-enabled": true, "description": "edited"}, nil, nil)
		assertStatus(t, "privilege escalation that is already on", code, body, http.StatusOK)
		code, body = patch(map[string]any{"become-enabled": false}, nil, nil)
		assertStatus(t, "turning privilege escalation off", code, body, http.StatusOK)
		f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
		code, body = patch(map[string]any{"become-enabled": true}, nil, nil)
		assertStatus(t, "turning it on with credential read", code, body, http.StatusOK)
	})

	t.Run("a job that has not finished", func(t *testing.T) {
		f.exec(t, "UPDATE ansible_job_templates SET run_image_id = NULL, agent_pool_id = NULL, become_enabled = false WHERE id = ?", f.template)
		hold(t)
		// A launch stores a pending job with the template's credentials.
		f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
		code, body := f.call(t, http.MethodPost, template+"/launch", "")
		job := createdResource(t, code, body)
		if n := f.rows(t, "SELECT count(*) FROM ansible_job_credentials WHERE ansible_job_id = ?", job.ID); n != 1 {
			t.Fatalf("the launched job holds %d credentials, want 1", n)
		}

		f.grant(t, templateEditor(), nil)
		refusedWhileWaiting := func(t *testing.T, what string, code int, body []byte) {
			t.Helper()
			if code != http.StatusForbidden || !bytes.Contains(body, []byte("have not finished")) {
				t.Errorf("%s = %d, want the refusal that names the unfinished jobs (%s)", what, code, body)
			}
			var stored models.AnsibleJobTemplate
			if err := f.db.First(&stored, "id = ?", f.template).Error; err != nil || stored.RunImageID != nil {
				t.Errorf("%s left run image %v (%v), want none", what, stored.RunImageID, err)
			}
		}
		for _, status := range []string{"pending", "running"} {
			f.exec(t, "UPDATE ansible_jobs SET status = ? WHERE id = ?", status, job.ID)
			code, body = patch(map[string]any{"run-image-id": image.ID.String()}, nil, []string{})
			refusedWhileWaiting(t, "a run image in an edit that empties the set while a job is "+status, code, body)
		}
		if n := f.rows(t, "SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template); n != 1 {
			t.Errorf("the refused edits left %d credentials on the template, want 1", n)
		}
		// The job keeps the pool it was launched on, so the template's pool may change.
		code, body = patch(nil, map[string]string{"agent-pool": pool.ID.String()}, []string{})
		assertStatus(t, "an agent pool in an edit that empties the set while a job waits", code, body, http.StatusOK)
		// What a waiting job does not take from the template at its start is still free to change.
		code, body = patch(map[string]any{"description": "while a job waits"}, nil, []string{})
		assertStatus(t, "an edit that only empties the set while a job waits", code, body, http.StatusOK)
		code, body = patch(map[string]any{"run-image-id": image.ID.String()}, nil, nil)
		refusedWhileWaiting(t, "a run image for a template without credentials while a job with them waits", code, body)

		// Once the job has finished, the template is edited as any template without credentials.
		f.exec(t, "UPDATE ansible_jobs SET status = 'successful' WHERE id = ?", job.ID)
		code, body = patch(map[string]any{"run-image-id": image.ID.String()}, nil, nil)
		assertStatus(t, "a run image once the job has finished", code, body, http.StatusOK)
	})
}

// TestTemplateEdit_NamesWhatTheCallerMayRead: an inventory or a playbook the caller may not read is
// answered as one that does not exist, and sending the one the template already names asks nothing.
func TestTemplateEdit_NamesWhatTheCallerMayRead(t *testing.T) {
	f := setupCredentialUse(t)
	template := "/api/v2/ansible/job-templates/" + f.template.String()
	patch := func(toOne map[string]string) (int, []byte) {
		return f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates", map[string]any{}, toOne, nil))
	}
	inventoryOf := func(t *testing.T) string {
		t.Helper()
		var tmpl models.AnsibleJobTemplate
		if err := f.db.First(&tmpl, "id = ?", f.template).Error; err != nil {
			t.Fatal(err)
		}
		return tmpl.InventoryID.String()
	}
	sibling := f.sibInventory.String()
	// The fixture removes the sibling's inventory before the template, so the template lets go first.
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("inventory_id", f.inventory)
	})

	// A project role reads its own project's inventories, not another project's.
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	code, body := patch(map[string]string{"inventory": sibling})
	assertBadRequest(t, code, body, "inventory not found")
	missingCode, missingBody := patch(map[string]string{"inventory": uuid.NewString()})
	if missingCode != code || !bytes.Equal(missingBody, body) {
		t.Errorf("an unreadable inventory answers %d %s, a missing one %d %s", code, body, missingCode, missingBody)
	}
	if got := inventoryOf(t); got != f.inventoryID {
		t.Errorf("the refused edit left inventory %s", got)
	}
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write", f.sibling: "write"})
	code, body = patch(map[string]string{"inventory": sibling})
	assertStatus(t, "an inventory the caller may run jobs on", code, body, http.StatusOK)

	// The stored one is sent with every save and is not checked again.
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "write"})
	code, body = patch(map[string]string{"inventory": sibling})
	assertStatus(t, "the inventory the template already names", code, body, http.StatusOK)

	// Template write without playbook read, on an inventory that stands in no one's way.
	f.exec(t, "UPDATE ansible_job_templates SET inventory_id = ? WHERE id = ?", f.inventory, f.template)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true}, nil)
	code, body = patch(map[string]string{"playbook": f.playbook2})
	assertBadRequest(t, code, body, "playbook not found in the template's project")
	code, body = patch(map[string]string{"playbook": f.playbook})
	assertStatus(t, "the playbook the template already names", code, body, http.StatusOK)
	f.grant(t, &models.TeamOrganizationAccess{ManageAnsibleJobTemplates: true, ReadAnsiblePlaybooks: true}, nil)
	code, body = patch(map[string]string{"playbook": f.playbook2})
	assertStatus(t, "a playbook the caller may read", code, body, http.StatusOK)
}

// TestTemplateEdit_AnotherOrganizationsInventoryBeforeCredentialUse: an inventory of another
// organization is answered as one that does not exist, also to a caller who may read it there and
// who would be refused for the change itself.
func TestTemplateEdit_AnotherOrganizationsInventoryBeforeCredentialUse(t *testing.T) {
	f := setupCredentialUse(t)
	// The caller owns the second organization, so they read its inventory.
	team := &models.Team{ID: uuid.New(), OrganizationID: f.otherOrgID, Name: "owners"}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("organization_id = ? AND user_id = ?", f.otherOrgID, f.member).Delete(&models.OrganizationMember{})
	})
	for _, row := range []any{
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.otherOrgID, UserID: f.member},
		team, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: f.member},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	f.grant(t, templateEditor(), nil)
	patch := func(inventory string) (int, []byte) {
		return f.call(t, http.MethodPatch, "/api/v2/ansible/job-templates/"+f.template.String(),
			neighbourDocument(t, "ansible-job-templates", map[string]any{}, map[string]string{"inventory": inventory}, nil))
	}
	code, body := patch(f.otherInventory)
	assertBadRequest(t, code, body, "inventory not found")
	missingCode, missingBody := patch(uuid.NewString())
	if missingCode != code || !bytes.Equal(missingBody, body) {
		t.Errorf("another organization's inventory answers %d %s, a missing one %d %s", code, body, missingCode, missingBody)
	}
}

// TestCredentialUse_TemplateVariables: a template's variables are passed to its jobs beside the
// template's own, so writing one is held to the same rule.
func TestCredentialUse_TemplateVariables(t *testing.T) {
	f := setupCredentialUse(t)
	repo := repository.NewAnsibleJobTemplateVariableRepository(f.db)
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewJobTemplateVariableHandlerV2(repo, repository.NewAnsibleJobTemplateRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo),
		variable.NewServiceWithTemplateVariables(nil, nil, nil, repo, bytes.Repeat([]byte{3}, 32)))
	h.SetRepositories(orgRepo, projectRepo)
	router := storedAsSentRouter()
	router.POST("/api/v2/ansible/job-templates/:id/vars", h.Create)
	router.PATCH("/api/v2/ansible/job-templates/:id/vars/:variable_id", h.Update)
	router.DELETE("/api/v2/ansible/job-templates/:id/vars/:variable_id", h.Delete)
	vars := "/api/v2/ansible/job-templates/" + f.template.String() + "/vars"
	call := func(method, path string, attrs map[string]any) (int, []byte) {
		body := ""
		if attrs != nil {
			body = neighbourDocument(t, "vars", attrs, nil, nil)
		}
		return storedAsSentCall(t, router, method, path, f.member, body)
	}
	t.Cleanup(func() { f.db.Where("job_template_id = ?", f.template).Delete(&models.AnsibleJobTemplateVariable{}) })
	kept := &models.AnsibleJobTemplateVariable{JobTemplateID: f.template, Key: "kept_" + uuid.NewString()[:6], Value: "old", Category: "env"}
	if err := repo.Create(kept); err != nil {
		t.Fatal(err)
	}
	one := vars + "/" + kept.ID
	count := func(t *testing.T) int64 {
		t.Helper()
		return f.rows(t, "SELECT count(*) FROM ansible_job_template_variables WHERE job_template_id = ?", f.template)
	}
	value := func(t *testing.T) string {
		t.Helper()
		var v models.AnsibleJobTemplateVariable
		if err := f.db.First(&v, "id = ?", kept.ID).Error; err != nil {
			t.Fatal(err)
		}
		return v.Value
	}
	fresh := func() map[string]any {
		return map[string]any{"key": "added_" + uuid.NewString()[:6], "value": "x", "category": "env"}
	}

	f.exec(t, "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred)
	f.grant(t, templateEditor(), nil)
	code, body := call(http.MethodPost, vars, fresh())
	assertCredentialUseRefused(t, "a new variable without credential read", code, body)
	code, body = call(http.MethodPatch, one, map[string]any{"value": "new"})
	assertCredentialUseRefused(t, "another value without credential read", code, body)
	code, body = call(http.MethodDelete, one, nil)
	assertCredentialUseRefused(t, "a removal without credential read", code, body)
	if count(t) != 1 || value(t) != "old" {
		t.Errorf("the refused writes left %d variables, value %q", count(t), value(t))
	}

	f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: true}, nil)
	code, body = call(http.MethodPost, vars, fresh())
	assertStatus(t, "a new variable with credential read", code, body, http.StatusCreated)
	code, body = call(http.MethodPatch, one, map[string]any{"value": "new"})
	assertStatus(t, "another value with credential read", code, body, http.StatusOK)
	if count(t) != 2 || value(t) != "new" {
		t.Errorf("with credential read: %d variables, value %q", count(t), value(t))
	}

	// Decided on the template as the write finds it under its lock.
	f.grant(t, templateEditor(), nil)
	f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
	holder := holdRow(t, f.db, "ansible_job_templates", f.template, "")
	if err := holder.tx.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", f.template, f.sshCred).Error; err != nil {
		t.Fatal(err)
	}
	done := inBackground(func() { code, body = call(http.MethodPost, vars, fresh()) })
	holder.commitBehind(t, f.db, done)
	assertCredentialUseRefused(t, "a new variable for a template that got a credential meanwhile", code, body)

	// A template that holds no credential: template write is enough.
	f.exec(t, "DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", f.template)
	code, body = call(http.MethodPost, vars, fresh())
	assertStatus(t, "a new variable for a template without credentials", code, body, http.StatusCreated)
	code, body = call(http.MethodPatch, one, map[string]any{"value": "newer"})
	assertStatus(t, "another value for a template without credentials", code, body, http.StatusOK)
	code, body = call(http.MethodDelete, one, nil)
	assertStatus(t, "a removal for a template without credentials", code, body, http.StatusNoContent)
}
