// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What every Ansible launch endpoint answers about pools, identities, job types and its body (#1376):
//
//   - a named pool of the organization that does not let the project use it answers 400 naming the
//     pool and the project, except on a direct launch, where it answers as a pool that does not
//     exist; another organization's pool and one that does not exist answer the same
//     400 byte for byte; the organization's hosted pool is accepted;
//   - with no pool, a launch takes the project's default (or, for an organization-scoped inventory,
//     its launch project's), and the job shows where the pool came from;
//   - a pool that does not offer the job's identity binding answers 422 naming both, on the ad hoc,
//     Run Command, template, relaunch and provisioning callback endpoints;
//   - a template carries job-type and its two ask-on-launch flags, and a launch override needs its flag;
//   - a launch body refuses attributes it does not read, such as job_type.
//
// Every refusal stores no job.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run 'TestLaunchPolicy'

//go:build integration

package ansible

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// launchPolicyFixture adds pools, an identity binding and a provisioning callback route to the
// neighbour fixture. The first organization's project defaults to poolOK, which holds its binding.
type launchPolicyFixture struct {
	*neighbourScopeFixture
	org                     uuid.UUID
	projectName             string
	hosted                  uuid.UUID
	poolOK, poolNo, poolAlt *models.AgentPool
	binding                 *models.IdentityBinding
}

func setupLaunchPolicy(t *testing.T) *launchPolicyFixture {
	t.Helper()
	nf := setupNeighbourScope(t)
	var project models.Project
	if err := nf.db.First(&project, "id = ?", nf.projectID).Error; err != nil {
		t.Fatal(err)
	}
	f := &launchPolicyFixture{neighbourScopeFixture: nf, org: project.OrganizationID, projectName: project.Name}
	hosted, _, err := repository.HostedPoolOf(nf.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	f.hosted = hosted
	f.poolOK = f.pool(t, "ok", true)
	f.poolNo = f.pool(t, "no", false)
	f.poolAlt = f.pool(t, "alt", true)
	f.binding = &models.IdentityBinding{ID: uuid.New(), OrganizationID: f.org, AgentPoolID: f.poolOK.ID, Name: "lpol-" + uuid.NewString()[:8], Mechanism: "kubernetes-service-account", ServiceAccount: "lpol"}
	if err := nf.db.Create(f.binding).Error; err != nil {
		t.Fatal(err)
	}
	f.setProjectDefault(t, nf.projectID, f.poolOK, &f.binding.ID)
	t.Cleanup(func() {
		nf.db.Model(&models.Project{}).Where("organization_id = ?", f.org).Updates(map[string]any{"identity_binding_id": nil, "default_agent_pool_id": nil, "default_execution_mode": "remote"})
		nf.db.Model(&models.AnsibleJobTemplate{}).Where("project_id = ?", nf.projectID).Update("agent_pool_id", nil)
		nf.db.Where("id = ?", f.binding.ID).Delete(&models.IdentityBinding{})
		for _, p := range []*models.AgentPool{f.poolOK, f.poolNo, f.poolAlt} {
			nf.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", p.ID)
		}
		nf.db.Model(&models.AnsibleJob{}).Where("project_id = ?", nf.projectID).Update("agent_pool_id", nil)
		nf.db.Where("organization_id = ?", f.org).Delete(&models.AgentPool{})
	})

	jobService := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(nf.db), repository.NewAnsiblePlaybookRepository(nf.db),
		repository.NewAnsibleInventoryRepository(nf.db), repository.NewAnsibleJobTemplateRepository(nf.db), repository.NewProjectRepository(nf.db), nil)
	callbacks := NewProvisioningCallbackHandler(repository.NewAnsibleJobTemplateRepository(nf.db), jobService)
	nf.router.POST("/api/v2/ansible/job-templates/:id/callback", callbacks.Handle)
	return f
}

func (f *launchPolicyFixture) pool(t *testing.T, name string, allowProject bool) *models.AgentPool {
	t.Helper()
	p := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org, Name: "lpol-" + name + "-" + uuid.NewString()[:8], Kind: models.AgentPoolKindCustomer}
	if err := f.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	if allowProject {
		f.allow(t, p, f.projectID)
	}
	return p
}

func (f *launchPolicyFixture) allow(t *testing.T, p *models.AgentPool, project uuid.UUID) {
	t.Helper()
	if err := f.db.Exec("INSERT INTO agent_pool_allowed_projects (agent_pool_id, project_id) VALUES (?, ?)", p.ID, project).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *launchPolicyFixture) setProjectDefault(t *testing.T, project uuid.UUID, pool *models.AgentPool, binding *uuid.UUID) {
	t.Helper()
	if err := f.db.Model(&models.Project{}).Where("id = ?", project).Updates(map[string]any{
		"default_execution_mode": settings.ExecutionModeAgent, "default_agent_pool_id": pool.ID, "identity_binding_id": binding,
	}).Error; err != nil {
		t.Fatal(err)
	}
}

// jobCount counts the jobs of the first organization's project.
func (f *launchPolicyFixture) jobCount(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("project_id = ?", f.projectID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *launchPolicyFixture) storedPool(t *testing.T, id string) (*uuid.UUID, models.AgentPoolSource, models.AnsibleJobType) {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.Select("agent_pool_id", "agent_pool_source", "job_type").First(&job, "id = ?", id).Error; err != nil {
		t.Fatalf("reloading job %s: %v", id, err)
	}
	return job.AgentPoolID, job.AgentPoolSource, job.JobType
}

// adHoc is an ad hoc playbook launch document, naming agent-pool when pool is not empty.
func (f *launchPolicyFixture) adHoc(t *testing.T, pool string, attrs map[string]any) string {
	t.Helper()
	if attrs == nil {
		attrs = neighbourName()
	}
	toOne := f.own("", "")
	if pool != "" {
		toOne["agent-pool"] = pool
	}
	return neighbourDocument(t, "ansible-jobs", attrs, toOne, nil)
}

func (f *launchPolicyFixture) orgJobs() string {
	return "/api/v2/organizations/" + f.orgName + "/ansible/jobs"
}

func (f *launchPolicyFixture) runCommand(t *testing.T, inventory uuid.UUID, attrs map[string]any) (int, []byte) {
	t.Helper()
	attrs["module"] = "ping"
	raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-jobs", "attributes": attrs}})
	if err != nil {
		t.Fatal(err)
	}
	return f.call(t, http.MethodPost, "/api/v2/ansible/inventories/"+inventory.String()+"/actions/run-command", string(raw))
}

// detail is the detail of the first error in an error document.
func detail(t *testing.T, body []byte) string {
	t.Helper()
	var doc struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) == 0 {
		t.Fatalf("not an error document: %s", body)
	}
	return doc.Errors[0].Detail
}

func contains(body []byte, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(string(body), p) {
			return false
		}
	}
	return true
}

func TestLaunchPolicy_NamedPools(t *testing.T) {
	f := setupLaunchPolicy(t)
	before := f.jobCount(t)

	type launcher func(pool string) (int, []byte)
	for name, launch := range map[string]launcher{
		"an ad hoc launch": func(pool string) (int, []byte) {
			return f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, pool, nil))
		},
		"Run Command": func(pool string) (int, []byte) {
			return f.runCommand(t, f.inventory, map[string]any{"project-id": f.project, "agent-pool-id": pool})
		},
	} {
		t.Run(name, func(t *testing.T) {
			code, body := launch(f.poolNo.ID.String())
			want := fmt.Sprintf("agent pool %q does not let project %q use it; choose a pool the project may use, or add the project to the pool's allowed projects", f.poolNo.Name, f.projectName)
			if name == "an ad hoc launch" {
				// A direct launch may come from a project key, so it does not name the pool (#1438).
				want = "Agent pool not found in this organization"
			}
			if code != http.StatusBadRequest || detail(t, body) != want {
				t.Errorf("a pool the project may not use: %d %s, want 400 with %q", code, body, want)
			}
			codeForeign, foreign := launch(f.otherPool)
			codeMissing, missing := launch(uuid.NewString())
			if codeForeign != http.StatusBadRequest || codeMissing != http.StatusBadRequest || string(foreign) != string(missing) {
				t.Errorf("another organization's pool answers %d %s and a missing one %d %s, want the same 400", codeForeign, foreign, codeMissing, missing)
			}
			if got := detail(t, missing); got != "Agent pool not found in this organization" {
				t.Errorf("a missing pool's detail is %q, want %q", got, "Agent pool not found in this organization")
			}
			if after := f.jobCount(t); after != before {
				t.Fatalf("the refused launches stored %d job(s)", after-before)
			}
		})
	}

	// The organization's hosted pool may be named, so a launch can choose hosted capacity over the
	// project's default. The project's binding lives on poolOK, so drop it for this launch.
	if err := f.db.Model(&models.Project{}).Where("id = ?", f.projectID).Update("identity_binding_id", nil).Error; err != nil {
		t.Fatal(err)
	}
	code, body := f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, f.hosted.String(), nil))
	created := createdResource(t, code, body)
	if pool, source, _ := f.storedPool(t, created.ID); pool == nil || *pool != f.hosted || source != models.AgentPoolSourceJob {
		t.Errorf("an ad hoc launch naming the hosted pool stored %v from %q, want %s from %q", pool, source, f.hosted, models.AgentPoolSourceJob)
	}
	code, body = f.runCommand(t, f.inventory, map[string]any{"project-id": f.project, "agent-pool-id": f.hosted.String()})
	created = createdResource(t, code, body)
	if pool, source, _ := f.storedPool(t, created.ID); pool == nil || *pool != f.hosted || source != models.AgentPoolSourceJob {
		t.Errorf("Run Command naming the hosted pool stored %v from %q, want %s from %q", pool, source, f.hosted, models.AgentPoolSourceJob)
	}
}

func TestLaunchPolicy_DefaultPools(t *testing.T) {
	f := setupLaunchPolicy(t)

	code, body := f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, "", map[string]any{"name": neighbourName()["name"], "job-type": "check"}))
	created := createdResource(t, code, body)
	if pool, source, jobType := f.storedPool(t, created.ID); pool == nil || *pool != f.poolOK.ID || source != models.AgentPoolSourceProject || jobType != models.AnsibleJobTypeCheck {
		t.Errorf("the reproduction of #1376 stored a %q job on %v from %q, want a check job on the project's default %s", jobType, pool, source, f.poolOK.ID)
	}
	if got := created.Attributes["agent-pool-source"]; got != string(models.AgentPoolSourceProject) {
		t.Errorf("the job resource shows agent-pool-source %v, want %q", got, models.AgentPoolSourceProject)
	}

	code, body = f.runCommand(t, f.inventory, map[string]any{"project-id": f.project})
	created = createdResource(t, code, body)
	if pool, source, _ := f.storedPool(t, created.ID); pool == nil || *pool != f.poolOK.ID || source != models.AgentPoolSourceProject {
		t.Errorf("Run Command with a project stored %v from %q, want the project's default %s", pool, source, f.poolOK.ID)
	}

	// An organization-scoped inventory runs under the organization's default project.
	defaultProject := &models.Project{ID: uuid.New(), OrganizationID: f.org, Name: "renamed"}
	if err := repository.NewProjectRepository(f.db).Create(defaultProject); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("project_id = ?", defaultProject.ID).Delete(&models.AnsibleJob{})
		f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE project_id = ?", defaultProject.ID)
		f.db.Where("id = ?", defaultProject.ID).Delete(&models.Project{})
	})
	f.allow(t, f.poolAlt, defaultProject.ID)
	f.setProjectDefault(t, defaultProject.ID, f.poolAlt, nil)
	code, body = f.runCommand(t, f.inventory, map[string]any{})
	created = createdResource(t, code, body)
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", created.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.AgentPoolID == nil || *job.AgentPoolID != f.poolAlt.ID || job.AgentPoolSource != models.AgentPoolSourceProject {
		t.Errorf("Run Command on an organization-scoped inventory stored %v from %q, want the default project's %s", job.AgentPoolID, job.AgentPoolSource, f.poolAlt.ID)
	}
}

func TestLaunchPolicy_RunCommandProjectLookupErrors(t *testing.T) {
	f := setupLaunchPolicy(t)
	code, body := f.runCommand(t, f.inventory, map[string]any{})
	if code != http.StatusBadRequest || detail(t, body) != errNoDefaultProject.Error() {
		t.Fatalf("missing default project: %d %s, want 400 with the missing-project detail", code, body)
	}

	// Fail the project lookup after the inventory has loaded.
	const cause = "injected project lookup failure"
	queries := f.db.Callback().Query()
	name := "test:run-command-project-" + uuid.NewString()
	if err := queries.Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "projects" {
			tx.AddError(errors.New(cause))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queries.Remove(name); err != nil {
			t.Error(err)
		}
	})

	code, body = f.runCommand(t, f.inventory, map[string]any{})
	if code != http.StatusInternalServerError || detail(t, body) != "Could not resolve the inventory's project" || contains(body, cause) {
		t.Errorf("project lookup error: %d %s, want a generic 500", code, body)
	}
	var jobs int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("inventory_id = ?", f.inventory).Count(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if jobs != 0 {
		t.Errorf("project lookup errors created %d jobs, want none", jobs)
	}
}

func TestLaunchPolicy_IdentityNotOffered(t *testing.T) {
	f := setupLaunchPolicy(t)
	want := func(t *testing.T, what string, code int, body []byte) {
		t.Helper()
		if code != http.StatusUnprocessableEntity || !contains(body, f.binding.Name, f.poolAlt.Name) {
			t.Errorf("%s: %d %s, want 422 naming the binding and the pool", what, code, body)
		}
	}

	before := f.jobCount(t)
	code, body := f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, f.poolAlt.ID.String(), nil))
	want(t, "an ad hoc launch", code, body)
	code, body = f.runCommand(t, f.inventory, map[string]any{"project-id": f.project, "agent-pool-id": f.poolAlt.ID.String()})
	want(t, "Run Command", code, body)

	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{
		"agent_pool_id": f.poolAlt.ID, "allow_callbacks": true, "host_config_key": "lpol-key",
	}).Error; err != nil {
		t.Fatal(err)
	}
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", "")
	want(t, "a template launch", code, body)
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "lpol-host", Hostname: "192.0.2.1", Enabled: true}
	if err := f.db.Create(host).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", host.ID).Delete(&models.AnsibleInventoryHost{}) })
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/callback", `{"host_config_key":"lpol-key"}`)
	want(t, "a provisioning callback", code, body)
	if after := f.jobCount(t); after != before {
		t.Fatalf("the refused launches stored %d job(s)", after-before)
	}

	// A relaunch of a job whose pool no longer offers the project's binding.
	code, body = f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, "", nil))
	created := createdResource(t, code, body)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", created.ID).Updates(map[string]any{"status": models.AnsibleJobStatusSuccessful, "agent_pool_id": f.poolAlt.ID}).Error; err != nil {
		t.Fatal(err)
	}
	before = f.jobCount(t)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+created.ID+"/actions/relaunch", "")
	want(t, "a relaunch", code, body)
	if after := f.jobCount(t); after != before {
		t.Fatalf("the refused relaunch stored %d job(s)", after-before)
	}
}

func TestLaunchPolicy_RelaunchOnAPoolTheProjectMayNoLongerUse(t *testing.T) {
	f := setupLaunchPolicy(t)
	code, body := f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, "", map[string]any{"name": neighbourName()["name"], "job-type": "check", "diff-mode": true}))
	created := createdResource(t, code, body)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", created.ID).Update("status", models.AnsibleJobStatusSuccessful).Error; err != nil {
		t.Fatal(err)
	}
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+created.ID+"/actions/relaunch", "")
	again := createdResource(t, code, body)
	if pool, source, jobType := f.storedPool(t, again.ID); pool == nil || *pool != f.poolOK.ID || source != models.AgentPoolSourceProject || jobType != models.AnsibleJobTypeCheck {
		t.Errorf("the relaunch is a %q job on %v from %q, want a check job on %s from %q", jobType, pool, source, f.poolOK.ID, models.AgentPoolSourceProject)
	}

	f.db.Exec("DELETE FROM agent_pool_allowed_projects WHERE agent_pool_id = ?", f.poolOK.ID)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+created.ID+"/actions/relaunch", "")
	if code != http.StatusBadRequest || !contains(body, f.poolOK.Name) {
		t.Errorf("relaunching onto a pool the project may no longer use: %d %s, want 400 naming the pool", code, body)
	}
}

func TestLaunchPolicy_TemplateAttributesAndOverrides(t *testing.T) {
	f := setupLaunchPolicy(t)
	tmplPath := "/api/v2/ansible/job-templates/" + f.template.String()
	patch := func(attrs map[string]any) (int, []byte) {
		raw, _ := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-job-templates", "attributes": attrs}})
		return f.call(t, http.MethodPatch, tmplPath, string(raw))
	}

	code, body := patch(map[string]any{"description": "lpol"})
	if code != http.StatusOK || !contains(body, `"job-type":"run"`, `"ask-job-type-on-launch":false`, `"ask-diff-mode-on-launch":false`) {
		t.Fatalf("a template read: %d %s, want job-type run and both prompts off", code, body)
	}
	if code, body = patch(map[string]any{"job-type": "scan"}); code != http.StatusUnprocessableEntity || !contains(body, "job-type") {
		t.Errorf("job-type scan: %d %s, want 422 naming job-type", code, body)
	}

	// The create endpoint: defaults on the read, 422 for another job type, 400 for a pool the
	// project may not use, and neither refusal stores a template.
	create := func(attrs map[string]any, pool string) (int, []byte) {
		toOne := f.own("", "")
		if pool != "" {
			toOne["agent-pool"] = pool
		}
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/job-templates", neighbourDocument(t, "ansible-job-templates", attrs, toOne, nil))
	}
	templates := func() int64 {
		return f.rows(t, "SELECT count(*) FROM ansible_job_templates WHERE project_id = ?", f.projectID)
	}
	if code, body = create(neighbourName(), ""); code != http.StatusCreated || !contains(body, `"job-type":"run"`, `"ask-job-type-on-launch":false`, `"ask-diff-mode-on-launch":false`) {
		t.Fatalf("a created template: %d %s, want job-type run and both prompts off", code, body)
	}
	createdCheck := neighbourName()
	createdCheck["job-type"], createdCheck["ask-job-type-on-launch"], createdCheck["ask-diff-mode-on-launch"] = "check", true, true
	if code, body = create(createdCheck, ""); code != http.StatusCreated || !contains(body, `"job-type":"check"`, `"ask-job-type-on-launch":true`, `"ask-diff-mode-on-launch":true`) {
		t.Fatalf("a created check template: %d %s, want job-type check and both prompts on", code, body)
	}
	beforeTemplates := templates()
	scan := neighbourName()
	scan["job-type"] = "scan"
	if code, body = create(scan, ""); code != http.StatusUnprocessableEntity || !contains(body, "job-type") {
		t.Errorf("creating with job-type scan: %d %s, want 422 naming job-type", code, body)
	}
	if code, body = create(neighbourName(), f.poolNo.ID.String()); code != http.StatusBadRequest || !contains(body, f.poolNo.Name) {
		t.Errorf("creating on a pool the project may not use: %d %s, want 400 naming the pool", code, body)
	}
	if after := templates(); after != beforeTemplates {
		t.Fatalf("the refused creates stored %d template(s)", after-beforeTemplates)
	}

	launch := func(attrs map[string]any) (int, []byte) {
		raw, _ := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-jobs", "attributes": attrs}})
		return f.call(t, http.MethodPost, tmplPath+"/launch", string(raw))
	}
	before := f.jobCount(t)
	if code, body = launch(map[string]any{"job-type": "check"}); code != http.StatusBadRequest || !contains(body, "ask-job-type-on-launch") {
		t.Errorf("job-type check with the prompt off: %d %s, want 400 naming ask-job-type-on-launch", code, body)
	}
	if code, body = launch(map[string]any{"diff-mode": true}); code != http.StatusBadRequest || !contains(body, "ask-diff-mode-on-launch") {
		t.Errorf("diff-mode with the prompt off: %d %s, want 400 naming ask-diff-mode-on-launch", code, body)
	}
	if after := f.jobCount(t); after != before {
		t.Fatalf("the refused launches stored %d job(s)", after-before)
	}
	// The template's own values are accepted with both prompts off.
	code, body = launch(map[string]any{"job-type": "run", "diff-mode": false})
	own := createdResource(t, code, body)
	if _, _, jobType := f.storedPool(t, own.ID); jobType != models.AnsibleJobTypeRun {
		t.Errorf("a launch sending the template's own values made a %q job, want run", jobType)
	}

	if code, body = patch(map[string]any{"job-type": "check", "ask-job-type-on-launch": true, "ask-diff-mode-on-launch": true}); code != http.StatusOK || !contains(body, `"job-type":"check"`, `"ask-job-type-on-launch":true`, `"ask-diff-mode-on-launch":true`) {
		t.Fatalf("setting the job type and prompts: %d %s", code, body)
	}
	// An empty job type on update is refused, never read as the create default: a check template
	// silently turned into a run template would change hosts on its next launch.
	if code, body = patch(map[string]any{"job-type": ""}); code != http.StatusUnprocessableEntity || !contains(body, "job-type") {
		t.Errorf("job-type \"\" on update: %d %s, want 422 naming job-type", code, body)
	}
	if code, body = patch(map[string]any{"description": "lpol"}); code != http.StatusOK || !contains(body, `"job-type":"check"`) {
		t.Errorf("after the refused update the template reads %d %s, want job-type check", code, body)
	}
	code, body = launch(map[string]any{"job-type": "run", "diff-mode": true})
	created := createdResource(t, code, body)
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", created.ID).Error; err != nil {
		t.Fatal(err)
	}
	if job.JobType != models.AnsibleJobTypeRun || !job.DiffMode {
		t.Errorf("a launch with both prompts on made a %q job with diff mode %v, want run with diff mode", job.JobType, job.DiffMode)
	}

	raw, _ := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-job-templates", "relationships": map[string]any{"agent-pool": map[string]any{"data": map[string]any{"id": f.poolNo.ID.String(), "type": "agent-pools"}}}}})
	if code, body = f.call(t, http.MethodPatch, tmplPath, string(raw)); code != http.StatusBadRequest || !contains(body, f.poolNo.Name) {
		t.Errorf("a template pool the project may not use: %d %s, want 400 naming the pool", code, body)
	}
}

func TestLaunchPolicy_CallbackRunsACheckTemplateOnTheDefaultPool(t *testing.T) {
	f := setupLaunchPolicy(t)
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Updates(map[string]any{
		"job_type": models.AnsibleJobTypeCheck, "allow_callbacks": true, "host_config_key": "lpol-key",
	}).Error; err != nil {
		t.Fatal(err)
	}
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "lpol-host", Hostname: "192.0.2.1", Enabled: true}
	if err := f.db.Create(host).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", host.ID).Delete(&models.AnsibleInventoryHost{}) })
	code, body := f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/callback", `{"host_config_key":"lpol-key"}`)
	created := createdResource(t, code, body)
	if pool, source, jobType := f.storedPool(t, created.ID); jobType != models.AnsibleJobTypeCheck || pool == nil || *pool != f.poolOK.ID || source != models.AgentPoolSourceProject {
		t.Errorf("the callback made a %q job on %v from %q, want a check job on the project's default %s", jobType, pool, source, f.poolOK.ID)
	}
}

func TestLaunchPolicy_LaunchBodiesAreClosed(t *testing.T) {
	f := setupLaunchPolicy(t)
	before := f.jobCount(t)

	attrs := neighbourName()
	attrs["job_type"] = "check"
	code, body := f.call(t, http.MethodPost, f.orgJobs(), f.adHoc(t, "", attrs))
	if code != http.StatusBadRequest || !contains(body, "job_type") {
		t.Errorf("an ad hoc launch with job_type: %d %s, want 400 naming job_type", code, body)
	}
	code, body = f.call(t, http.MethodPost, f.orgJobs(), neighbourDocument(t, "ansible-jobs", neighbourName(), map[string]string{
		"project": f.project, "playbook": f.playbook, "inventory": f.inventoryID, "agentPool": f.poolOK.ID.String(),
	}, nil))
	if code != http.StatusBadRequest || !contains(body, "agentPool") {
		t.Errorf("an ad hoc launch with an unknown relationship: %d %s, want 400 naming it", code, body)
	}
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", `{"data":{"type":"ansible-jobs","attributes":{"diffMode":true}}}`)
	if code != http.StatusBadRequest || !contains(body, "diffMode") {
		t.Errorf("a template launch with diffMode: %d %s, want 400 naming diffMode", code, body)
	}
	// A relationships member that is not an object must not switch the check off: a misspelled
	// job_type would then be dropped and a requested dry run would change hosts.
	for _, relationships := range []string{`[]`, `"x"`, `7`} {
		code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch",
			`{"data":{"type":"ansible-jobs","attributes":{"job_type":"check"},"relationships":`+relationships+`}}`)
		if code != http.StatusBadRequest {
			t.Errorf("a template launch with job_type and relationships %s: %d %s, want 400", relationships, code, body)
		}
	}
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", `{"data":{"type":"ansible-jobs","attributes":{"limit":"web"},"relationships":[]}}`)
	if code != http.StatusBadRequest || !contains(body, "data.relationships") {
		t.Errorf("a template launch with array relationships: %d %s, want 400 naming data.relationships", code, body)
	}
	// The decoder that follows matches member names case-insensitively, so the check does too.
	for _, launch := range []string{
		`{"data":{"type":"ansible-jobs","Attributes":{"job_type":"check","limit":"web"}}}`,
		`{"data":{"type":"ansible-jobs","ATTRIBUTES":{"job_type":"check"}}}`,
		`{"data":{"type":"ansible-jobs","attributes":{"limit":"web"},"Relationships":{"agentPool":{"data":{"id":"x"}}}}}`,
	} {
		code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", launch)
		if code != http.StatusBadRequest {
			t.Errorf("a template launch %s: %d %s, want 400", launch, code, body)
		}
	}
	code, body = f.call(t, http.MethodPost, f.orgJobs(), `{"data":{"type":"ansible-jobs","attributes":`+mustJSON(t, neighbourName())+`,"Relationships":{"project":{"data":{"id":"`+f.project+`"}},"playbook":{"data":{"id":"`+f.playbook+`"}},"inventory":{"data":{"id":"`+f.inventoryID+`"}},"agentPool":{"data":{"id":"x"}}}}}`)
	if code != http.StatusBadRequest || !contains(body, "agentPool") {
		t.Errorf("an ad hoc launch with an unknown relationship under Relationships: %d %s, want 400 naming it", code, body)
	}
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", `{"data":{"type":"ansible-jobs","attributes":[]}}`)
	if code != http.StatusBadRequest || !contains(body, "data.attributes") {
		t.Errorf("a template launch with array attributes: %d %s, want 400 naming data.attributes", code, body)
	}
	if after := f.jobCount(t); after != before {
		t.Fatalf("the refused launches stored %d job(s)", after-before)
	}
}
