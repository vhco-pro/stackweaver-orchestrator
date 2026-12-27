// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a job's artifacts hold of its machine credential's key, passphrase, become user, become method
// and port (#1626, D2): the settings of the credential the launch path decides, as stored when the
// artifacts are served, and nothing at all when they cannot be read or may not reach a tool.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under a
// unique name and removed by primary key. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestAnsibleArtifacts_|TestJobArtifacts_DefaultsAreNotSent'

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// machineCredentialFixture serves artifacts and completions of jobs whose credentials are encrypted
// with secretVarsTestKey.
type machineCredentialFixture struct {
	*agentPrepFixture
	api         *gin.Engine
	tokens      *apikey.Service
	crypto      *crypto.CryptoService
	inventories *ansible.InventoryService
}

func setupMachineCredentials(t *testing.T) *machineCredentialFixture {
	t.Helper()
	f := &machineCredentialFixture{agentPrepFixture: setupAgentPrepFixture(t)}
	var err error
	if f.crypto, err = crypto.NewCryptoService(secretVarsTestKey); err != nil {
		t.Fatal(err)
	}
	f.tokens = apikey.NewService(repository.NewAPIKeyRepository(f.db), nil, nil, nil)
	f.inventories = ansible.NewInventoryService(repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db))
	h := &RunnerAgentHandler{
		db:               f.db,
		apiKeyService:    f.tokens,
		jobExecRepo:      repository.NewRunnerJobExecutionRepository(f.db),
		ansibleJobRepo:   repository.NewAnsibleJobRepository(f.db),
		credentialRepo:   repository.NewAnsibleCredentialRepository(f.db),
		inventoryService: f.inventories,
		cryptoService:    f.crypto,
		storageClient:    newSnapshotStore(),
	}
	f.api = f.router(func(authed *gin.RouterGroup) {
		authed.POST("/jobs/:id/token", middleware.RequireRunnerToken(), h.JobToken)
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
		authed.GET("/jobs/:id/status", h.GetJobStatus)
		authed.POST("/jobs/:id/complete", h.JobComplete)
	})
	return f
}

func (f *machineCredentialFixture) seal(t *testing.T, plaintext string) string {
	t.Helper()
	sealed, err := f.crypto.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// credential inserts a machine credential as given, past every check the API makes.
func (f *machineCredentialFixture) credential(t *testing.T, cred models.AnsibleCredential) *models.AnsibleCredential {
	t.Helper()
	cred.ID, cred.OrganizationID, cred.Name = uuid.New(), f.orgA, "credset-"+uuid.NewString()[:12]
	if cred.Type == "" {
		cred.Type = models.CredentialTypeSSH
	}
	if err := f.db.Create(&cred).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", cred.ID).Delete(&models.AnsibleCredential{}) })
	return &cred
}

// attach gives a job its credential.
func (f *machineCredentialFixture) attach(t *testing.T, job, credential uuid.UUID) {
	t.Helper()
	if err := f.db.Exec(`INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)`, job, credential).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Exec(`DELETE FROM ansible_job_credentials WHERE ansible_job_id = ?`, job) })
}

// claimedJob is an ad hoc job with the credential that runner a1 holds.
func (f *machineCredentialFixture) claimedJob(t *testing.T, credential uuid.UUID) *models.AnsibleJob {
	t.Helper()
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).
		Updates(map[string]any{"job_type": models.AnsibleJobTypeAdHoc, "module": "ping"}).Error; err != nil {
		t.Fatal(err)
	}
	// The execution a claim records, which a completion ends.
	if err := f.db.Create(&models.RunnerJobExecution{
		RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning,
	}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
	f.attach(t, job.ID, credential)
	return job
}

// artifacts fetches a job's artifacts with a token of its current attempt.
func (f *machineCredentialFixture) artifacts(t *testing.T, job uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	name := "job-" + job.String()
	if code, _ := f.mintJobToken(t, f.api, f.tokens, "a1", job.String(), name); code != http.StatusOK {
		t.Fatalf("minting the job token = %d", code)
	}
	return runnerDo(t, f.api, name, http.MethodGet, "/api/v2/runner/jobs/"+job.String()+"/artifacts", nil)
}

// served is the credential of an artifacts answer that must be a 200.
func served(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var doc struct {
		Credential map[string]any `json:"credential"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("artifacts = %d %s (%v), want 200", rec.Code, rec.Body, err)
	}
	if doc.Credential == nil {
		t.Fatalf("the artifacts hold no credential: %s", rec.Body)
	}
	return doc.Credential
}

// refusedJob checks that the job's artifacts are refused with reason and without any credential, and
// that the real executor, given that answer, ends the job as failed before it starts a tool.
func (f *machineCredentialFixture) refusedJob(t *testing.T, credential uuid.UUID, reason string, secrets ...string) {
	t.Helper()
	job := f.claimedJob(t, credential)
	rec := f.artifacts(t, job.ID)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), reason) {
		t.Errorf("artifacts = %d %s, want 409 with %q", rec.Code, rec.Body, reason)
	}
	for _, held := range append(secrets, `"credential":`, "PRIVATE KEY") {
		if strings.Contains(rec.Body.String(), held) {
			t.Errorf("the refusal holds %q: %s", held, rec.Body)
		}
	}

	stubs := t.TempDir()
	for _, tool := range []string{"ansible-playbook", "ansible-galaxy"} {
		if err := os.WriteFile(filepath.Join(stubs, tool), []byte(argsStub), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-Key", "job-"+job.ID.String())
		f.api.ServeHTTP(w, r)
	}))
	defer srv.Close()
	client := executor.NewClient(srv.URL, "job-token", f.runnerA1.ID.String())
	res := ansibleexec.Execute(t.Context(), client, ansibleexec.Job{ID: job.ID.String()}, ansibleexec.Options{WorkRoot: t.TempDir(), StatusInterval: 50 * time.Millisecond})
	if res.Status != "failed" || !strings.Contains(res.ErrorMessage, reason) {
		t.Errorf("the executor reported %+v, want failed with %q", res, reason)
	}
	if _, err := os.Stat(filepath.Join(stubs, "args")); err == nil {
		t.Error("a tool was started")
	}
	var stored models.AnsibleJob
	if err := f.db.First(&stored, "id = ?", job.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != models.AnsibleJobStatusFailed || !strings.Contains(stored.ErrorMessage, reason) {
		t.Errorf("the job is %s with %q, want failed with %q", stored.Status, stored.ErrorMessage, reason)
	}
}

func TestAnsibleArtifacts_UndecryptableKeyOrPassphrase(t *testing.T) {
	f := setupMachineCredentials(t)
	const key, passphrase, password = "the-stored-key", "the-stored-passphrase", "the-stored-password"
	whole := func() models.AnsibleCredential {
		return models.AnsibleCredential{SSHPrivateKey: f.seal(t, key), SSHPassphrase: f.seal(t, passphrase)}
	}

	readable := f.credential(t, whole())
	got := served(t, f.artifacts(t, f.claimedJob(t, readable.ID).ID))
	if got["ssh_key"] != key || got["ssh_key_passphrase"] != passphrase {
		t.Fatalf("a readable pair is served as %v", got)
	}

	const unreadable = "bm90IGEgc2VhbGVkIHZhbHVlIGF0IGFsbCwganVzdCB0ZXh0"
	for name, spoil := range map[string]func(*models.AnsibleCredential){
		"the key":                          func(c *models.AnsibleCredential) { c.SSHPrivateKey = unreadable },
		"the passphrase":                   func(c *models.AnsibleCredential) { c.SSHPassphrase = unreadable },
		"the key, beside a password":       func(c *models.AnsibleCredential) { c.SSHPrivateKey, c.Password = unreadable, f.seal(t, password) },
		"the passphrase beside a password": func(c *models.AnsibleCredential) { c.SSHPassphrase, c.Password = unreadable, f.seal(t, password) },
	} {
		t.Run(name, func(t *testing.T) {
			cred := whole()
			spoil(&cred)
			f.refusedJob(t, f.credential(t, cred).ID, "The credential's SSH key or its passphrase cannot be decrypted", key, passphrase, password)
		})
	}
}

func TestAnsibleArtifacts_StoredInvalidSetting(t *testing.T) {
	f := setupMachineCredentials(t)
	for name, tc := range map[string]struct {
		cred    models.AnsibleCredential
		setting string
	}{
		"a become user that is an option": {models.AnsibleCredential{SSHBecomeUser: "-x"}, "ssh-become-user"},
		"an unknown become method":        {models.AnsibleCredential{BecomeMethod: "sodu"}, "become-method"},
		"a port out of range":             {models.AnsibleCredential{SSHPort: 70000}, "ssh-port"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cred.Password = f.seal(t, "the-stored-password")
			f.refusedJob(t, f.credential(t, tc.cred).ID, "The credential's "+tc.setting+" is not valid: must be ", "the-stored-password")
		})
	}
}

func TestJobArtifacts_DefaultsAreNotSent(t *testing.T) {
	f := setupMachineCredentials(t)
	fields := []string{"become_user", "become_method", "port", "ssh_key_passphrase"}

	none := served(t, f.artifacts(t, f.claimedJob(t, f.credential(t, models.AnsibleCredential{Username: "deploy"}).ID).ID))
	for _, field := range fields {
		if value, present := none[field]; present {
			t.Errorf("a credential without %s is served with %v", field, value)
		}
	}

	for _, credentialType := range []models.CredentialType{models.CredentialTypeSSH, models.CredentialTypeMachineSSH} {
		all := served(t, f.artifacts(t, f.claimedJob(t, f.credential(t, models.AnsibleCredential{
			Type: credentialType, SSHBecomeUser: "root", BecomeMethod: "su", SSHPort: 22,
		}).ID).ID))
		if all["become_user"] != "root" || all["become_method"] != "su" || all["port"] != float64(22) {
			t.Errorf("a %s credential that names root, su and 22 is served as %v", credentialType, all)
		}
	}
}

// A managed host without a port is served without ansible_port so the credential's port applies;
// a host with any port (22 included) is served with ansible_port so it outranks the credential's
// port (#1661). TestEngine_Port shows what Ansible makes of both.
func TestAnsibleArtifacts_ManagedHostPorts(t *testing.T) {
	f := setupMachineCredentials(t)
	sfx := uuid.NewString()[:8]
	intPtr := func(v int) *int { return &v }
	hosts := map[string]struct {
		port      *int
		variables models.InventoryVariables
		want      any
	}{
		"unset-" + sfx:    {nil, nil, nil},
		"chosen22-" + sfx: {intPtr(22), nil, float64(22)},
		"other-" + sfx:    {intPtr(2022), nil, float64(2022)},
		"var22-" + sfx:    {intPtr(2022), models.InventoryVariables{"ansible_port": 22}, float64(22)},
	}
	for name, host := range hosts {
		created, err := f.inventories.CreateHost(t.Context(), f.inventory, name, "", "10.0.0.1", host.port, host.variables, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", created.ID).Delete(&models.AnsibleInventoryHost{}) })
	}

	rec := f.artifacts(t, f.claimedJob(t, f.credential(t, models.AnsibleCredential{SSHPort: 2222}).ID).ID)
	if got := served(t, rec); got["port"] != float64(2222) {
		t.Errorf("the credential is served with port %v, want 2222", got["port"])
	}
	var doc struct {
		Inventory string `json:"inventory_content"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var inventory map[string]struct {
		Hosts map[string]map[string]any `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(doc.Inventory), &inventory); err != nil {
		t.Fatalf("the served inventory %q: %v", doc.Inventory, err)
	}
	for name, host := range hosts {
		found := false
		for _, group := range inventory {
			vars, in := group.Hosts[name]
			if !in {
				continue
			}
			found = true
			if host.want == nil {
				if got, present := vars["ansible_port"]; present {
					t.Errorf("host %s is served with ansible_port %v, want key absent", name, got)
				}
			} else if got, present := vars["ansible_port"]; !present || got != host.want {
				t.Errorf("host %s is served with ansible_port %v (present=%v), want %v", name, got, present, host.want)
			}
		}
		if !found {
			t.Errorf("the served inventory has no host %s: %s", name, doc.Inventory)
		}
	}

	renderedINI, err := f.inventories.GenerateInventoryINI(f.inventory)
	if err != nil {
		t.Fatalf("generating INI inventory: %v", err)
	}
	effectiveINIPort := func(hostName string) (string, bool) {
		for _, line := range strings.Split(renderedINI, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] != hostName {
				continue
			}
			var port string
			var has bool
			for _, tok := range fields[1:] {
				if v, ok := strings.CutPrefix(tok, "ansible_port="); ok {
					port, has = v, true
				}
			}
			return port, has
		}
		t.Fatalf("the rendered INI has no host %s:\n%s", hostName, renderedINI)
		return "", false
	}
	for name, host := range hosts {
		got, has := effectiveINIPort(name)
		if host.want == nil {
			if has {
				t.Errorf("INI host %s has ansible_port=%s, want none", name, got)
			}
		} else {
			want := fmt.Sprintf("%.0f", host.want)
			if !has || got != want {
				t.Errorf("INI host %s effective ansible_port = %q (present=%v), want %q", name, got, has, want)
			}
		}
	}
}

func TestAnsibleArtifacts_CredentialByPath(t *testing.T) {
	f := setupMachineCredentials(t)
	db := f.db
	// A relaunch keeps the pool its job was given, so the project must be allowed to use it.
	organizationWidePool(t, db, f.poolA)
	// Each path serves every setting of its credential.
	settings := func(name, method string, port int) (*models.AnsibleCredential, map[string]any) {
		cred := f.credential(t, models.AnsibleCredential{
			Username: "login-" + name, SSHBecomeUser: name, BecomeMethod: method, SSHPort: port, BecomePassword: f.seal(t, "become-"+name),
			SSHPrivateKey: f.seal(t, "key-"+name), SSHPassphrase: f.seal(t, "phrase-"+name),
		})
		return cred, map[string]any{
			"type": "ssh", "username": "login-" + name, "become_user": name, "become_method": method, "port": float64(port),
			"become_password": "become-" + name, "ssh_key": "key-" + name, "ssh_key_passphrase": "phrase-" + name,
		}
	}
	a, ofA := settings("a", "su", 2201)
	b, ofB := settings("b", "doas", 2202)

	sfx := uuid.NewString()[:8]
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.projectA, Name: "credset-pb-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	template := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.projectA, PlaybookID: playbook.ID, InventoryID: f.inventory,
		Name: "credset-tmpl-" + sfx, AllowSimultaneous: true,
	}
	workflow := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.orgA, ProjectID: f.projectA, Name: "credset-wf-" + sfx, AllowSimultaneous: true}
	node := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeJobTemplate, JobTemplateID: &template.ID, Identifier: "step-" + sfx}
	schedule := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: f.orgA, Name: "credset-sched-" + sfx, Type: models.ScheduleTypeJobTemplate,
		Status: models.ScheduleStatusDisabled, JobTemplateID: &template.ID, CronExpression: "0 2 * * *",
	}
	for _, row := range []any{playbook, template, workflow, node, schedule} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		// Children first, every statement scoped to this test's rows.
		runs := db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id = ?", workflow.ID)
		db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		db.Where("workflow_id = ?", workflow.ID).Delete(&models.AnsibleWorkflowJob{})
		db.Where("id = ?", schedule.ID).Delete(&models.AnsibleSchedule{})
		db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id IN (?)", db.Model(&models.AnsibleJob{}).Select("id").Where("project_id = ?", f.projectA))
		db.Where("project_id = ?", f.projectA).Delete(&models.AnsibleJob{})
		db.Where("id = ?", node.ID).Delete(&models.AnsibleWorkflowNode{})
		db.Where("id = ?", workflow.ID).Delete(&models.AnsibleWorkflow{})
		db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", template.ID)
		db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
	})
	templateUses := func(credential uuid.UUID) {
		t.Helper()
		if err := db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", template.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", template.ID, credential).Error; err != nil {
			t.Fatal(err)
		}
	}

	jobRepo, templateRepo, playbookRepo := repository.NewAnsibleJobRepository(db), repository.NewAnsibleJobTemplateRepository(db), repository.NewAnsiblePlaybookRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	// No queue: a launch stores the job and dispatches nothing.
	jobs := ansible.NewJobService(jobRepo, playbookRepo, repository.NewAnsibleInventoryRepository(db), templateRepo, repository.NewProjectRepository(db), nil)
	jobs.SetOrganizationRepo(orgRepo)
	engine := ansible.NewWorkflowEngineService(repository.NewAnsibleWorkflowRepository(db), jobRepo, jobs, nil, nil)
	scheduler := ansible.NewSchedulerService(repository.NewAnsibleScheduleRepository(db), jobRepo, templateRepo, playbookRepo, nil, jobs)

	launched := func(job *models.AnsibleJob, err error) uuid.UUID {
		t.Helper()
		if err != nil {
			t.Fatalf("launching: %v", err)
		}
		return job.ID
	}
	// claim gives the job to runner a1, as an accepted offer does.
	claim := func(job uuid.UUID) {
		t.Helper()
		if err := db.Model(&models.AnsibleJob{}).Where("id = ?", job).
			Updates(map[string]any{"status": models.AnsibleJobStatusRunning, "runner_id": f.runnerA1.ID, "agent_pool_id": f.poolA}).Error; err != nil {
			t.Fatal(err)
		}
	}
	yields := func(path string, job uuid.UUID, want map[string]any) {
		t.Helper()
		claim(job)
		got := served(t, f.artifacts(t, job))
		for member, value := range got {
			if value == "" {
				delete(got, member)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the job of %s holds %v, want %v", path, got, want)
		}
	}

	templateUses(a.ID)
	first := launched(jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil))
	held := launched(jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil))
	templateUses(b.ID)

	yields("the launch before the template changed", first, ofA)
	yields("a relaunch of it", launched(jobs.RelaunchJob(t.Context(), first, nil)), ofA)
	yields("a new launch", launched(jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil)), ofB)

	run, err := engine.LaunchWorkflow(t.Context(), workflow.ID, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var step models.AnsibleWorkflowNodeJob
	if err := db.First(&step, "workflow_job_id = ?", run.ID).Error; err != nil || step.AnsibleJobID == nil {
		t.Fatalf("the workflow's node started no job: %+v (%v)", step, err)
	}
	yields("a workflow node", *step.AnsibleJobID, ofB)

	ran, err := scheduler.RunScheduleNowContext(t.Context(), schedule.ID, nil)
	if err != nil || ran.LastJobID == nil {
		t.Fatalf("the schedule started no job: %+v (%v)", ran, err)
	}
	yields("a schedule", *ran.LastJobID, ofB)

	yields("Run Command", launched(jobs.LaunchAdHoc(t.Context(), ansible.LaunchAdHocInput{
		ProjectID: f.projectA, InventoryID: f.inventory, Module: "ping", CredentialIDs: []uuid.UUID{a.ID},
	})), ofA)

	if err := db.Model(&models.AnsibleCredential{}).Where("id = ?", a.ID).Update("ssh_become_user", "a2").Error; err != nil {
		t.Fatal(err)
	}
	ofA["become_user"] = "a2"
	yields("a launch from before the credential was edited", held, ofA)

	// Each slice needs a host of its own.
	for _, name := range []string{"slice-a-" + sfx, "slice-b-" + sfx} {
		host, err := f.inventories.CreateHost(t.Context(), f.inventory, name, "", "", nil, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Where("id = ?", host.ID).Delete(&models.AnsibleInventoryHost{}) })
	}
	if err := db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", template.ID).Update("job_slice_count", 2).Error; err != nil {
		t.Fatal(err)
	}
	sliced, err := jobs.LaunchFromTemplate(t.Context(), template.ID, nil, nil)
	if err != nil || sliced.SliceGroupID == nil {
		t.Fatalf("launching two slices: %+v (%v)", sliced, err)
	}
	slices, err := jobs.ListJobsBySliceGroup(f.projectA, *sliced.SliceGroupID)
	if err != nil || len(slices) != 2 {
		t.Fatalf("the sliced launch made %d jobs (%v), want 2", len(slices), err)
	}
	for _, slice := range slices {
		yields(fmt.Sprintf("slice %d", slice.SliceNumber), slice.ID, ofB)
	}

	// Another job's token, and the token of a claim that ended, open nothing.
	path := "/api/v2/runner/jobs/" + held.String() + "/artifacts"
	if rec := runnerDo(t, f.api, "job-"+first.String(), http.MethodGet, path, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "a2") {
		t.Errorf("another job's token = %d %s, want 403", rec.Code, rec.Body)
	}
	if err := db.Model(&models.AnsibleJob{}).Where("id = ?", held).Updates(map[string]any{"status": models.AnsibleJobStatusPending, "runner_id": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if rec := runnerDo(t, f.api, "job-"+held.String(), http.MethodGet, path, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "a2") {
		t.Errorf("the token of an ended claim = %d %s, want 403", rec.Code, rec.Body)
	}
}

// The inventory a job gets is the inventory's own: the machine credential's user and password are
// defaults that go beside it, so what a host or a group names wins, as in AWX. It is so too for the one
// host of a provisioning callback.
func TestAnsibleArtifacts_CredentialLeavesTheInventoryAlone(t *testing.T) {
	f := setupMachineCredentials(t)
	host, err := f.inventories.CreateHost(t.Context(), f.inventory, "own-"+uuid.NewString()[:8], "", "192.0.2.7", nil,
		models.InventoryVariables{"ansible_user": "ubuntu", "ansible_password": "of-the-host"}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", host.ID).Delete(&models.AnsibleInventoryHost{}) })
	other, err := f.inventories.CreateHost(t.Context(), f.inventory, "other-"+uuid.NewString()[:8], "", "192.0.2.8", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.AnsibleInventoryHost{}) })
	credential := f.credential(t, models.AnsibleCredential{Type: models.CredentialTypeMachineSSH, Username: "deploy", Password: f.seal(t, "of-the-credential")})

	for _, callback := range []bool{false, true} {
		t.Run(fmt.Sprintf("callback %v", callback), func(t *testing.T) {
			job := f.claimedJob(t, credential.ID)
			want := map[string]map[string]any{
				host.Name:  {"ansible_host": "192.0.2.7", "ansible_user": "ubuntu", "ansible_password": "of-the-host"},
				other.Name: {"ansible_host": "192.0.2.8"},
			}
			if callback {
				delete(want, other.Name)
				if err := f.db.Model(job).Updates(map[string]any{"limit": host.Name, "callback_address": "192.0.2.7"}).Error; err != nil {
					t.Fatal(err)
				}
			}
			rec := f.artifacts(t, job.ID)
			if got := served(t, rec); got["username"] != "deploy" || got["password"] != "of-the-credential" {
				t.Errorf("the credential is served as %v, want its user and password", got)
			}
			var doc struct {
				Inventory string `json:"inventory_content"`
			}
			var inventory map[string]struct {
				Hosts map[string]map[string]any `json:"hosts"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(doc.Inventory), &inventory); err != nil {
				t.Fatal(err)
			}
			got := map[string]map[string]any{}
			for _, group := range inventory {
				for name, vars := range group.Hosts {
					got[name] = vars
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the hosts are served as %v, want %v", got, want)
			}
		})
	}
}
