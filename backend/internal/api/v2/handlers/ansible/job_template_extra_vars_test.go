// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Job template extra vars keep exact numbers through writes, reads and launch (#1282).

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestJobTemplateExtraVars_KeepExactNumbers(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db

	var seeded models.AnsibleJobTemplate
	if err := db.Where("id = ?", f.templateID).First(&seeded).Error; err != nil {
		t.Fatalf("reading the fixture template: %v", err)
	}
	var orgName string
	if err := db.Raw(`SELECT o.name FROM organizations o JOIN projects p ON p.organization_id = o.id WHERE p.id = ?`,
		seeded.ProjectID).Scan(&orgName).Error; err != nil || orgName == "" {
		t.Fatalf("reading the fixture organization: %v", err)
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo)
	// No queue: a launch stores the job and dispatches nothing.
	jobService := ansiblesvc.NewJobService(
		repository.NewAnsibleJobRepository(db),
		repository.NewAnsiblePlaybookRepository(db),
		f.inventoryRepo,
		templateRepo,
		projectRepo,
		nil,
	)
	playbooks := NewPlaybookHandler(
		repository.NewAnsiblePlaybookRepository(db), templateRepo, repository.NewAnsibleJobRepository(db),
		repository.NewAnsibleScheduleRepository(db), projectRepo, orgRepo, authService, rbacService,
		nil, nil, repository.NewVCSConnectionRepository(db), jobService,
	)
	jobs := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo, authService, rbacService)

	router := storedAsSentRouter()
	router.POST("/api/v2/organizations/:name/ansible/job-templates", playbooks.CreateTemplateByOrganization)
	router.GET("/api/v2/ansible/job-templates/:id", playbooks.GetTemplate)
	router.PATCH("/api/v2/ansible/job-templates/:id", playbooks.UpdateTemplate)
	router.POST("/api/v2/ansible/job-templates/:id/launch", jobs.LaunchFromTemplate)
	router.GET("/api/v2/ansible/jobs/:id", jobs.Get)

	var created []string
	// Registered after the fixture's cleanup, so it runs first: jobs, then the templates.
	t.Cleanup(func() {
		for _, id := range created {
			if err := db.Where("template_id = ?", id).Delete(&models.AnsibleJob{}).Error; err != nil {
				t.Errorf("deleting fixture jobs: %v", err)
			}
			if err := db.Where("id = ?", id).Delete(&models.AnsibleJobTemplate{}).Error; err != nil {
				t.Errorf("deleting fixture template: %v", err)
			}
		}
	})

	createBody := func(name string, extraVars string) string {
		attrs := `"name":"` + name + `"`
		if extraVars != "" {
			attrs += `,"extra-vars":` + extraVars
		}
		return `{"data":{"type":"ansible-job-templates","attributes":{` + attrs + `},"relationships":{` +
			`"project":{"data":{"type":"projects","id":"` + seeded.ProjectID.String() + `"}},` +
			`"playbook":{"data":{"type":"ansible-playbooks","id":"` + seeded.PlaybookID.String() + `"}},` +
			`"inventory":{"data":{"type":"ansible-inventories","id":"` + seeded.InventoryID.String() + `"}}}}}`
	}
	create := func(t *testing.T, name, extraVars string) (string, map[string]any) {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodPost,
			"/api/v2/organizations/"+orgName+"/ansible/job-templates", f.owner.ID, createBody(name, extraVars))
		if code != http.StatusCreated {
			t.Fatalf("create = %d, want 201 (%s)", code, body)
		}
		resource := exactExtraVarsResource(t, body)
		created = append(created, resource.ID)
		return resource.ID, resource.Attributes
	}
	read := func(t *testing.T, id string) map[string]any {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodGet, "/api/v2/ansible/job-templates/"+id, f.owner.ID, "")
		if code != http.StatusOK {
			t.Fatalf("read = %d, want 200 (%s)", code, body)
		}
		return extraVarsObject(t, exactExtraVarsResource(t, body).Attributes)
	}
	launch := func(t *testing.T, id string) map[string]any {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/job-templates/"+id+"/launch", f.owner.ID, "")
		if code != http.StatusCreated {
			t.Fatalf("launch = %d, want 201 (%s)", code, body)
		}
		jobID := exactExtraVarsResource(t, body).ID
		code, body = storedAsSentCall(t, router, http.MethodGet, "/api/v2/ansible/jobs/"+jobID, f.owner.ID, "")
		if code != http.StatusOK {
			t.Fatalf("reading the job = %d, want 200 (%s)", code, body)
		}
		return extraVarsObject(t, exactExtraVarsResource(t, body).Attributes)
	}

	patch := func(t *testing.T, id, fields string) map[string]any {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodPatch, "/api/v2/ansible/job-templates/"+id, f.owner.ID,
			`{"data":{"type":"ansible-job-templates","id":"`+id+`","attributes":{`+fields+`}}}`)
		if code != http.StatusOK {
			t.Fatalf("update = %d, want 200 (%s)", code, body)
		}
		return extraVarsObject(t, exactExtraVarsResource(t, body).Attributes)
	}

	sfx := uuid.NewString()[:8]
	id, attrs := create(t, "extra-vars-exact-"+sfx, exactExtraVarsFixture)
	wantExactExtraVars(t, "create response", extraVarsObject(t, attrs), extraVarsFirstNumber)
	wantExtraVarsJSONB(t, db, "ansible_job_templates", id, extraVarsFirstNumber)
	wantExactExtraVars(t, "read after create", read(t, id), extraVarsFirstNumber)
	wantExactExtraVars(t, "job launched after create", launch(t, id), extraVarsFirstNumber)

	replacement := strings.Replace(exactExtraVarsFixture, extraVarsFirstNumber, extraVarsUpdateNumber, 1)
	wantExactExtraVars(t, "update response", patch(t, id, `"extra-vars":`+replacement), extraVarsUpdateNumber)
	wantExtraVarsJSONB(t, db, "ansible_job_templates", id, extraVarsUpdateNumber)
	wantExactExtraVars(t, "read after update", read(t, id), extraVarsUpdateNumber)
	wantExactExtraVars(t, "job launched after update", launch(t, id), extraVarsUpdateNumber)

	for _, fields := range []string{`"description":"an adjacent edit"`, `"extra-vars":null`} {
		wantExactExtraVars(t, fields, patch(t, id, fields), extraVarsUpdateNumber)
		wantExtraVarsJSONB(t, db, "ansible_job_templates", id, extraVarsUpdateNumber)
	}
	if updated, readback := patch(t, id, `"extra-vars":{}`), read(t, id); len(updated) != 0 || len(readback) != 0 {
		t.Errorf("cleared extra-vars = %v on update, %v on read, want {}", updated, readback)
	}
	wantEmptyExtraVarsJSONB(t, db, "ansible_job_templates", id)
	if err := db.Exec("UPDATE ansible_job_templates SET extra_vars = NULL WHERE id = ?", id).Error; err != nil {
		t.Fatalf("storing SQL NULL: %v", err)
	}
	if got := read(t, id); len(got) != 0 {
		t.Errorf("stored SQL NULL reads as %v, want {}", got)
	}

	for _, tc := range []struct{ name, value string }{
		{"omitted", ""}, {"null", "null"}, {"empty", "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, attrs := create(t, "extra-vars-"+tc.name+"-"+sfx, tc.value)
			if written, readback := extraVarsObject(t, attrs), read(t, id); len(written) != 0 || len(readback) != 0 {
				t.Errorf("extra-vars = %v on create, %v on read, want {}", written, readback)
			}
			wantEmptyExtraVarsJSONB(t, db, "ansible_job_templates", id)
		})
	}
}
