// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A provisioning callback starts one job for the one host that has the caller's address (#1647). The
// calls go through the API's own router, so the address is the one every request is given.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCallback_

//go:build integration

package ansible_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

const (
	callerAddress  = "192.0.2.7"
	callbackKey    = "the-template-host-config-key"
	jsonBody       = "application/json"
	formBody       = "application/x-www-form-urlencoded"
	noSingleMatch  = "The calling address does not match exactly one host of the template's inventory"
	callbackDenied = "Provisioning callbacks are not enabled for this template or the key is wrong"
)

// callbackFixture is an organization with a project, a playbook without a repository and the API's
// router. Each test seeds the templates and inventories it calls.
type callbackFixture struct {
	db       *gorm.DB
	router   *gin.Engine
	services *v2routes.AnsibleRouteServices
	keys     *apikey.Service
	org      *models.Organization
	project  *models.Project
	playbook *models.AnsiblePlaybook
}

func newCallbackFixture(t *testing.T) *callbackFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatalf("connecting to the test database: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrating the test schema: %v", err)
	}
	sfx := uuid.NewString()[:8]
	f := &callbackFixture{db: db, org: &models.Organization{ID: uuid.New(), Name: "callback-org-" + sfx}}
	f.project = &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "callback-proj-" + sfx}
	f.playbook = &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "callback-pb-" + sfx, PlaybookPath: "site.yml", SourceMode: models.PlaybookSourceModeCached}
	t.Cleanup(func() {
		inventories := db.Model(&models.AnsibleInventory{}).Select("id").Where("organization_id = ?", f.org.ID)
		templates := db.Model(&models.AnsibleJobTemplate{}).Select("id").Where("project_id = ?", f.project.ID)
		sets := db.Model(&models.VariableSet{}).Select("id").Where("organization_id = ?", f.org.ID)
		jobs := db.Model(&models.AnsibleJob{}).Select("id").Where("project_id = ?", f.project.ID)
		db.Where("organization_id = ?", f.org.ID).Delete(&models.WorkItem{})
		db.Where("job_id IN (?)", jobs).Delete(&models.AnsibleJobEvent{})
		db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id IN (?)", jobs)
		db.Where("project_id = ?", f.project.ID).Delete(&models.AnsibleJob{})
		db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id IN (?)", templates)
		db.Where("project_id = ?", f.project.ID).Delete(&models.AnsibleJobTemplate{})
		db.Where("variable_set_id IN (?)", sets).Delete(&models.VariableSetVariable{})
		db.Where("variable_set_id IN (?)", sets).Delete(&models.VariableSetProject{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.VariableSet{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.AnsibleCredential{})
		db.Where("inventory_id IN (?)", inventories).Delete(&models.AnsibleInventoryHost{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", f.playbook.ID).Delete(&models.AnsiblePlaybook{})
		db.Where("id = ?", f.project.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", f.org.ID).Delete(&models.AgentPool{})
		db.Where("name = ?", f.org.Name).Delete(&models.ReservedOrganizationName{})
		db.Where("id = ?", f.org.ID).Delete(&models.Organization{})
	})
	f.create(t, f.org, models.NewHostedPool(f.org.ID), f.project, f.playbook)

	// Every call comes from a few addresses, back to back, which the per-address limits exist to stop.
	for name, value := range map[string]string{
		"STORAGE_BACKEND": "disabled", "DEV_INSECURE_KEY": "1", "RATE_LIMIT_RPS": "100000", "RATE_LIMIT_BURST": "100000",
	} {
		t.Setenv(name, value)
	}
	f.keys = apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(f.keys)
	f.router, f.services = routes.SetupRoutes(db, nil, nil, queue.Prepared{}, authService, nil, nil, nil, f.keys, nil, nil)
	return f
}

func (f *callbackFixture) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

// inventory seeds a static inventory with one host per address, named host-0, host-1 and so on.
func (f *callbackFixture) inventory(t *testing.T, addresses ...string) *models.AnsibleInventory {
	t.Helper()
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "callback-inv-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic}
	f.create(t, inventory)
	for i, address := range addresses {
		f.create(t, &models.AnsibleInventoryHost{InventoryID: inventory.ID, Name: fmt.Sprintf("host-%d", i), Hostname: address, Enabled: true})
	}
	return inventory
}

// template seeds a job template that takes callbacks for inventory; change edits it first.
func (f *callbackFixture) template(t *testing.T, inventory *models.AnsibleInventory, change func(*models.AnsibleJobTemplate)) *models.AnsibleJobTemplate {
	t.Helper()
	template := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: f.playbook.ID, InventoryID: inventory.ID,
		Name: "callback-tmpl-" + uuid.NewString()[:8], AllowCallbacks: true, HostConfigKey: callbackKey,
	}
	if change != nil {
		change(template)
	}
	f.create(t, template)
	return template
}

// call makes a callback for the template from address with a body of contentType that holds key.
func (f *callbackFixture) call(t *testing.T, template uuid.UUID, address, contentType, key string) *httptest.ResponseRecorder {
	t.Helper()
	body := url.Values{"host_config_key": {key}}.Encode()
	if contentType == jsonBody {
		encoded, err := json.Marshal(map[string]string{"host_config_key": key})
		if err != nil {
			t.Fatal(err)
		}
		body = string(encoded)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/ansible/job-templates/"+template.String()+"/callback", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.RemoteAddr = address + ":4000"
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// wantJob reads the job an accepted callback answers with.
func (f *callbackFixture) wantJob(t *testing.T, rec *httptest.ResponseRecorder, status int) *models.AnsibleJob {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body)
	}
	var doc struct {
		Data struct {
			ID uuid.UUID `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body, err)
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", doc.Data.ID).Error; err != nil {
		t.Fatalf("reading the job of %s: %v", rec.Body, err)
	}
	return &job
}

// jobs are the template's jobs, oldest first.
func (f *callbackFixture) jobs(t *testing.T, template uuid.UUID) []models.AnsibleJob {
	t.Helper()
	var jobs []models.AnsibleJob
	if err := f.db.Order("created_at").Find(&jobs, "template_id = ?", template).Error; err != nil {
		t.Fatal(err)
	}
	return jobs
}

func (f *callbackFixture) wantRefused(t *testing.T, rec *httptest.ResponseRecorder, template uuid.UUID, status int, sentence string) {
	t.Helper()
	if rec.Code != status || !strings.Contains(rec.Body.String(), sentence) {
		t.Errorf("status = %d, want %d with %q: %s", rec.Code, status, sentence, rec.Body)
	}
	if jobs := f.jobs(t, template); len(jobs) != 0 {
		t.Errorf("the refused callback left %d jobs", len(jobs))
	}
}

// AC-01: the job is the one a launch of the template would make, for the host that called.
func TestCallback_MatchesOneHost(t *testing.T) {
	f := newCallbackFixture(t)
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "callback-pool-" + uuid.NewString()[:8], OrganizationScoped: true, Kind: models.AgentPoolKindCustomer}
	set := &models.VariableSet{OrganizationID: f.org.ID, Name: "callback-set-" + uuid.NewString()[:8], Scope: "project", ProjectID: &f.project.ID}
	f.create(t, pool, set)
	f.create(t, &models.VariableSetProject{VariableSetID: set.ID, ProjectID: f.project.ID},
		&models.VariableSetVariable{VariableSetID: set.ID, Key: "region", Value: "eu-west", Category: "env"})
	var credentials []uuid.UUID
	for _, credentialType := range []models.CredentialType{models.CredentialTypeSSH, models.CredentialTypeVault} {
		credential := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: f.org.ID, Name: "callback-" + string(credentialType) + "-" + uuid.NewString()[:8], Type: credentialType}
		f.create(t, credential)
		credentials = append(credentials, credential.ID)
	}
	template := f.template(t, f.inventory(t, "192.0.2.8", callerAddress), func(m *models.AnsibleJobTemplate) {
		m.JobSliceCount, m.AllowSimultaneous, m.AskLimitOnLaunch = 3, true, true
		m.Verbosity, m.Forks, m.Tags, m.SkipTags = 2, 7, "configure", "slow"
		m.BecomeEnabled, m.DiffMode, m.JobType = true, true, models.AnsibleJobTypeCheck
		m.AgentPoolID, m.ExtraVars = &pool.ID, models.InventoryVariables{"tier": "web"}
	})
	if err := repository.NewAnsibleJobTemplateRepository(f.db).ReplaceCredentials(template.ID, credentials); err != nil {
		t.Fatalf("attaching the credentials: %v", err)
	}

	got := f.wantJob(t, f.call(t, template.ID, callerAddress, jsonBody, callbackKey), http.StatusCreated)
	if jobs := f.jobs(t, template.ID); len(jobs) != 1 {
		t.Fatalf("the callback made %d jobs, want one", len(jobs))
	}
	if got.Limit != "host-1" || got.CallbackAddress != callerAddress || got.SliceCount != 1 || got.SliceGroupID != nil || got.QueuedAt == nil {
		t.Errorf("limit %q, callback address %q, slice count %d of group %v, queued at %v; want host-1, %s, 1 of none, a time",
			got.Limit, got.CallbackAddress, got.SliceCount, got.SliceGroupID, got.QueuedAt, callerAddress)
	}

	limit := "host-1"
	manual, err := f.services.JobService.LaunchFromTemplateWithOverrides(t.Context(), template.ID, ansiblesvc.TemplateLaunchOverrides{Limit: &limit}, nil)
	if err != nil {
		t.Fatalf("launching the template: %v", err)
	}
	// settings are what a launch takes from the template and from what applies to it.
	settings := func(job *models.AnsibleJob) string {
		attached, err := repository.NewAnsibleJobRepository(f.db).ListCredentialIDs(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(attached, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
		encoded, err := json.Marshal([]any{
			job.JobType, job.ExtraVars, job.VariableSetNames, job.Limit, job.Tags, job.SkipTags, job.Verbosity, job.Forks, job.BecomeEnabled, job.DiffMode,
			job.AgentPoolID, job.AgentPoolSource, job.PlaybookID, job.InventoryID, job.TimeoutSeconds, job.TimeoutLevel, job.RunImageBound, job.RunImageID, attached,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	var launched models.AnsibleJob
	if err := f.db.First(&launched, "id = ?", manual.ID).Error; err != nil {
		t.Fatal(err)
	}
	if callback, want := settings(got), settings(&launched); callback != want || !strings.Contains(callback, "eu-west") || !strings.Contains(callback, credentials[1].String()) {
		t.Errorf("the callback's job runs with\n%s\nand a launch of the template with\n%s", callback, want)
	}
}

// AC-06: no host and several hosts are told apart by nobody who holds only the key.
func TestCallback_NoSingleMatch(t *testing.T) {
	f := newCallbackFixture(t)
	var bodies []string
	for _, addresses := range [][]string{
		{"192.0.2.8"},
		{callerAddress, "::ffff:" + callerAddress},
		{"::ffff:" + callerAddress, callerAddress},
	} {
		template := f.template(t, f.inventory(t, addresses...), nil)
		rec := f.call(t, template.ID, callerAddress, jsonBody, callbackKey)
		f.wantRefused(t, rec, template.ID, http.StatusBadRequest, noSingleMatch)
		if strings.Contains(rec.Body.String(), callerAddress) {
			t.Errorf("the answer names the address: %s", rec.Body)
		}
		bodies = append(bodies, rec.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Errorf("the answers differ: %q", bodies)
	}
}

// AC-07: a machine that calls again gets the job it already has, until that job has ended.
func TestCallback_OneUnfinishedJobPerAddress(t *testing.T) {
	f := newCallbackFixture(t)
	inventory := f.inventory(t, callerAddress, "192.0.2.8")

	for _, ended := range []models.AnsibleJobStatus{models.AnsibleJobStatusSuccessful, models.AnsibleJobStatusCanceled} {
		t.Run("until the job is "+string(ended), func(t *testing.T) {
			template := f.template(t, inventory, nil)
			first := f.wantJob(t, f.call(t, template.ID, callerAddress, jsonBody, callbackKey), http.StatusCreated)
			for _, contentType := range []string{jsonBody, formBody} {
				if again := f.wantJob(t, f.call(t, template.ID, callerAddress, contentType, callbackKey), http.StatusOK); again.ID != first.ID {
					t.Errorf("a second call as %s answers with job %s, want %s", contentType, again.ID, first.ID)
				}
			}
			if err := f.db.Model(first).Update("status", models.AnsibleJobStatusRunning).Error; err != nil {
				t.Fatal(err)
			}
			if again := f.wantJob(t, f.call(t, template.ID, callerAddress, jsonBody, callbackKey), http.StatusOK); again.ID != first.ID {
				t.Errorf("a call while the job runs answers with job %s, want %s", again.ID, first.ID)
			}
			if other := f.wantJob(t, f.call(t, template.ID, "192.0.2.8", jsonBody, callbackKey), http.StatusCreated); other.ID == first.ID {
				t.Error("another machine's call answers with the first one's job")
			}
			if err := f.db.Model(first).Update("status", ended).Error; err != nil {
				t.Fatal(err)
			}
			if next := f.wantJob(t, f.call(t, template.ID, callerAddress, formBody, callbackKey), http.StatusCreated); next.ID == first.ID {
				t.Error("a call after the job ended answers with the ended job")
			}
		})
	}

	t.Run("two calls at once", func(t *testing.T) {
		for _, simultaneous := range []bool{false, true} {
			template := f.template(t, inventory, func(m *models.AnsibleJobTemplate) { m.AllowSimultaneous = simultaneous })
			answers := make([]*httptest.ResponseRecorder, 2)
			start := make(chan struct{})
			var calls sync.WaitGroup
			for i := range answers {
				calls.Go(func() {
					<-start
					answers[i] = f.call(t, template.ID, callerAddress, jsonBody, callbackKey)
				})
			}
			close(start)
			calls.Wait()
			if answers[0].Code > answers[1].Code {
				slices.Reverse(answers)
			}
			existing, created := f.wantJob(t, answers[0], http.StatusOK), f.wantJob(t, answers[1], http.StatusCreated)
			if existing.ID != created.ID || len(f.jobs(t, template.ID)) != 1 {
				t.Errorf("two calls at once made jobs %s and %s (allow simultaneous %t)", existing.ID, created.ID, simultaneous)
			}
		}
	})
}

// AC-10: both body forms are read, and the answer holds nothing of the job but its status and limit.
func TestCallback_BodyFormsAndRefusals(t *testing.T) {
	f := newCallbackFixture(t)
	inventory := f.inventory(t, callerAddress)
	for _, contentType := range []string{jsonBody, formBody} {
		t.Run(contentType, func(t *testing.T) {
			template := f.template(t, inventory, nil)
			rec := f.call(t, template.ID, callerAddress, contentType, callbackKey)
			job := f.wantJob(t, rec, http.StatusCreated)
			var doc struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"id": job.ID.String(), "type": "ansible-jobs", "attributes": map[string]any{"status": "pending", "limit": "host-0"}}
			if fmt.Sprint(doc.Data) != fmt.Sprint(want) {
				t.Errorf("the answer is %v, want %v", doc.Data, want)
			}

			for _, refusal := range []struct {
				name     string
				key      string
				change   func(*models.AnsibleJobTemplate)
				status   int
				sentence string
			}{
				{"a wrong key", "not-the-key", nil, http.StatusForbidden, callbackDenied},
				{"no key", "", nil, http.StatusBadRequest, "host_config_key is required"},
				{"a template without callbacks", callbackKey, func(m *models.AnsibleJobTemplate) { m.AllowCallbacks = false }, http.StatusForbidden, callbackDenied},
				{"a disabled template", callbackKey, func(m *models.AnsibleJobTemplate) { m.Disabled = true }, http.StatusConflict, "Job template is disabled"},
			} {
				t.Run(refusal.name, func(t *testing.T) {
					template := f.template(t, inventory, refusal.change)
					f.wantRefused(t, f.call(t, template.ID, callerAddress, contentType, refusal.key), template.ID, refusal.status, refusal.sentence)
				})
			}
		})
	}
	t.Run("a template that does not exist", func(t *testing.T) {
		missing := uuid.New()
		f.wantRefused(t, f.call(t, missing, callerAddress, jsonBody, callbackKey), missing, http.StatusNotFound, "Job template not found")
	})
	// curl sends a body as a form unless told otherwise, whatever it holds.
	t.Run("JSON sent as a form", func(t *testing.T) {
		template := f.template(t, inventory, nil)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/ansible/job-templates/"+template.ID.String()+"/callback",
			strings.NewReader(`{"host_config_key":"`+callbackKey+`"}`))
		req.Header.Set("Content-Type", formBody)
		req.RemoteAddr = callerAddress + ":4000"
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		f.wantJob(t, rec, http.StatusCreated)
	})
}

// AC-11: a variable that says where jobs connect would win over the caller's address.
func TestCallback_RefusesConnectionVariables(t *testing.T) {
	f := newCallbackFixture(t)
	inventory := f.inventory(t, callerAddress)
	const sentence = "The job template's variables set how its jobs connect, so it takes no provisioning callbacks"
	for _, variable := range []string{"ansible_host", "ansible_ssh_host", "ansible_port", "ansible_connection"} {
		t.Run(variable+" in the template's extra variables", func(t *testing.T) {
			template := f.template(t, inventory, func(m *models.AnsibleJobTemplate) {
				m.ExtraVars = models.InventoryVariables{variable: "local"}
			})
			rec := f.call(t, template.ID, callerAddress, jsonBody, callbackKey)
			f.wantRefused(t, rec, template.ID, http.StatusConflict, sentence)
			if strings.Contains(rec.Body.String(), variable) {
				t.Errorf("the answer names the variable: %s", rec.Body)
			}
		})
		t.Run(variable+" in a variable set", func(t *testing.T) {
			set := &models.VariableSet{OrganizationID: f.org.ID, Name: "callback-set-" + uuid.NewString()[:8], Scope: "project", ProjectID: &f.project.ID}
			f.create(t, set)
			f.create(t, &models.VariableSetProject{VariableSetID: set.ID, ProjectID: f.project.ID},
				&models.VariableSetVariable{VariableSetID: set.ID, Key: variable, Value: "local", Category: "env"})
			defer f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetProject{})
			template := f.template(t, inventory, nil)
			f.wantRefused(t, f.call(t, template.ID, callerAddress, jsonBody, callbackKey), template.ID, http.StatusConflict, sentence)
		})
	}
}

// handOut lets a launcher claim the job and returns what it gets for it.
func (f *callbackFixture) handOut(t *testing.T, job *models.AnsibleJob) (int, []byte) {
	t.Helper()
	runner := &models.Runner{ID: uuid.New(), OrganizationID: &f.org.ID, AgentPoolID: job.AgentPoolID, Name: "callback-runner-" + uuid.NewString()[:8], Status: models.RunnerStatusOnline, LastHeartbeatAt: new(time.Now()), MaxConcurrentJobs: 1}
	f.create(t, runner)
	t.Cleanup(func() {
		f.db.Where("organization_id = ? AND kind = ?", f.org.ID, models.APIKeyKindJob).Delete(&models.APIKey{})
		f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("runner_id", nil)
		f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
	})
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(map[string]any{
		"status": models.AnsibleJobStatusRunning, "runner_id": runner.ID, "attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	_, token, err := f.keys.CreateJobToken(f.org.ID, job.AgentPoolID, apikey.JobPrincipal{Kind: models.JobTypeAnsibleJob, JobID: job.ID.String(), RunnerID: runner.ID, Attempt: 1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The route sets a deadline on its connection, which a recorder does not have.
	server := httptest.NewServer(f.router)
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// AC-03: what the launcher gets is decided on the inventory it gets. TestExecute_ACallbackWhoseHostChangedStartsNoPlay
// is what the executor does with the refusal.
func TestCallback_InventoryChangedBeforeStart(t *testing.T) {
	const changedSentence = "The host that called is no longer the host this job was started for. Nothing was run."
	f := newCallbackFixture(t)
	update := func(columns map[string]any) func(*testing.T, *models.AnsibleInventoryHost) {
		return func(t *testing.T, host *models.AnsibleInventoryHost) {
			t.Helper()
			if err := f.db.Model(host).Updates(columns).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	remove := func(t *testing.T, host *models.AnsibleInventoryHost) {
		t.Helper()
		if err := f.db.Delete(&models.AnsibleInventoryHost{}, "id = ?", host.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	add := func(t *testing.T, host *models.AnsibleInventoryHost, name, address string) {
		t.Helper()
		f.create(t, &models.AnsibleInventoryHost{InventoryID: host.InventoryID, Name: name, Hostname: address, Enabled: true})
	}
	for _, tt := range []struct {
		name   string
		change func(*testing.T, *models.AnsibleInventoryHost)
		runs   bool
	}{
		{"nothing changed", func(*testing.T, *models.AnsibleInventoryHost) {}, true},
		{"renamed", update(map[string]any{"name": "renamed"}), false},
		{"disabled", update(map[string]any{"enabled": false}), false},
		{"deleted", remove, false},
		{"moved to another address", update(map[string]any{"hostname": "192.0.2.99"}), false},
		{"a second host has the address", func(t *testing.T, host *models.AnsibleInventoryHost) {
			t.Helper()
			add(t, host, "second", callerAddress)
		}, false},
		{"another host took the address", func(t *testing.T, host *models.AnsibleInventoryHost) {
			t.Helper()
			update(map[string]any{"hostname": "192.0.2.99"})(t, host)
			add(t, host, "second", callerAddress)
		}, false},
		{"deleted and created again", func(t *testing.T, host *models.AnsibleInventoryHost) {
			t.Helper()
			remove(t, host)
			add(t, host, host.Name, callerAddress)
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inventory := f.inventory(t, callerAddress, "192.0.2.8")
			job := f.wantJob(t, f.call(t, f.template(t, inventory, nil).ID, callerAddress, jsonBody, callbackKey), http.StatusCreated)
			var host models.AnsibleInventoryHost
			if err := f.db.First(&host, "inventory_id = ? AND name = ?", inventory.ID, job.Limit).Error; err != nil {
				t.Fatal(err)
			}
			tt.change(t, &host)

			code, body := f.handOut(t, job)
			var stored models.AnsibleJob
			if err := f.db.First(&stored, "id = ?", job.ID).Error; err != nil {
				t.Fatal(err)
			}
			if !tt.runs {
				if code != http.StatusConflict || !strings.Contains(string(body), changedSentence) {
					t.Errorf("artifacts = HTTP %d, want 409 with %q: %s", code, changedSentence, body)
				}
				if stored.Status != models.AnsibleJobStatusFailed || stored.ErrorMessage != changedSentence {
					t.Errorf("the job is %s: %q, want it failed with %q", stored.Status, stored.ErrorMessage, changedSentence)
				}
				return
			}
			var artifacts runnercontract.AnsibleArtifacts
			if err := json.Unmarshal(body, &artifacts); code != http.StatusOK || err != nil || artifacts.JobConfig == nil {
				t.Fatalf("artifacts = HTTP %d, %v: %s", code, err, body)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(artifacts.InventoryContent), &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"all":       map[string]any{"children": map[string]any{"ungrouped": nil}},
				"ungrouped": map[string]any{"hosts": map[string]any{host.Name: map[string]any{"ansible_host": callerAddress}}},
			}
			if !reflect.DeepEqual(got, want) || artifacts.JobConfig.Limit != "" || stored.Status != models.AnsibleJobStatusRunning {
				t.Errorf("the job is %s with limit %q and the inventory\n%s", stored.Status, artifacts.JobConfig.Limit, artifacts.InventoryContent)
			}
		})
	}
}
