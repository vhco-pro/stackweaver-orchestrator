// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The credentials of a custom type a job is handed (#991, D5): their values reach only the job's current
// attempt, and a job whose credentials would set one variable twice, or whose secret cannot be read, fails
// with a message that says so.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestCustomCredentialHandout

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

const (
	handedSecret = "handed-only-to-the-attempt" //nolint:gosec // G101: a test value that is searched for
	typeInputs   = `{"fields":[
		{"id":"address","label":"Address"},
		{"id":"token","label":"Token","secret":true},
		{"id":"note","label":"Note","format":"ssh_private_key"},
		{"id":"spare","label":"Spare","secret":true},
		{"id":"verify","label":"Verify","type":"boolean"}
	],"required":["address"]}`
)

// customHandout is a running job with the ways its credentials are stored, straight in the database so that
// no attach check is in the way.
type customHandout struct {
	*workItemRunnerFixture
	job *models.AnsibleJob
}

func newCustomHandout(t *testing.T) *customHandout {
	t.Helper()
	f := &customHandout{workItemRunnerFixture: setupWorkItemRunner(t)}
	f.withIdentities(t)
	f.job = f.runningJob(t, f.poolA, f.runnerA1)
	return f
}

func (f *customHandout) attach(t *testing.T, credential *models.AnsibleCredential) *models.AnsibleCredential {
	t.Helper()
	credential.ID, credential.OrganizationID = uuid.New(), f.orgA
	if err := f.db.Omit("CustomType").Create(credential).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_credential_id = ?", credential.ID)
		f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{})
	})
	if err := f.db.Exec("INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)", f.job.ID, credential.ID).Error; err != nil {
		t.Fatal(err)
	}
	return credential
}

func (f *customHandout) credentialType(t *testing.T, organization uuid.UUID, name, injectors string) *models.AnsibleCredentialType {
	t.Helper()
	credentialType := &models.AnsibleCredentialType{
		ID: uuid.New(), OrganizationID: organization, Name: name + "-" + uuid.NewString()[:8], Inputs: []byte(typeInputs), Injectors: []byte(injectors),
	}
	if err := f.db.Create(credentialType).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", credentialType.ID).Delete(&models.AnsibleCredentialType{}) })
	return credentialType
}

func (f *customHandout) sealed(t *testing.T, value string) string {
	t.Helper()
	sealed, err := f.h.cryptoService.Encrypt(value)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// custom attaches a credential of a new type with the injectors, and returns both.
func (f *customHandout) custom(t *testing.T, name, injectors string) (*models.AnsibleCredential, *models.AnsibleCredentialType) {
	t.Helper()
	credentialType := f.credentialType(t, f.orgA, name+"-type", injectors)
	return f.attach(t, &models.AnsibleCredential{
		Name: name, Type: models.CredentialTypeCustom, CredentialTypeID: &credentialType.ID,
		Inputs:       []byte(`{"address":"https://service.example.test"}`),
		SecretInputs: models.JobSecretVars{"token": f.sealed(t, handedSecret)},
	}), credentialType
}

func (f *customHandout) get(t *testing.T) (int, string) {
	t.Helper()
	rec := runnerDo(t, f.r, "job", http.MethodGet, "/api/v2/runner/jobs/"+f.job.ID.String()+"/artifacts", nil)
	return rec.Code, rec.Body.String()
}

func (f *customHandout) mint(t *testing.T) {
	t.Helper()
	if code, _ := f.mintJobToken(t, f.r, f.svc, "a1", f.job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("minting the job token = %d", code)
	}
}

func (f *customHandout) stored(t *testing.T) models.AnsibleJob {
	t.Helper()
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", f.job.ID).Error; err != nil {
		t.Fatal(err)
	}
	return job
}

// fails asserts that the job is not handed out and ends failed with one message, which holds all of names
// and no value of a credential.
func (f *customHandout) fails(t *testing.T, names ...string) string {
	t.Helper()
	f.mint(t)
	code, body := f.get(t)
	if code != http.StatusConflict {
		t.Fatalf("artifacts: %d %s, want 409", code, body)
	}
	job := f.stored(t)
	if job.Status != models.AnsibleJobStatusFailed {
		t.Errorf("the job is %s, want failed", job.Status)
	}
	for _, name := range names {
		if !strings.Contains(job.ErrorMessage, name) || !strings.Contains(body, strings.ReplaceAll(name, `"`, `\"`)) {
			t.Errorf("the job failed with %q and the runner got %s, want both to name %s", job.ErrorMessage, body, name)
		}
	}
	for _, text := range []string{body, job.ErrorMessage} {
		if strings.Contains(text, handedSecret) || strings.Contains(text, "service.example.test") {
			t.Errorf("a value of the credential is in %s", text)
		}
	}
	return job.ErrorMessage
}

// handedCredential is one entry of the artifacts' custom_credentials.
type handedCredential struct {
	Name         string         `json:"name"`
	Type         string         `json:"type"`
	Values       map[string]any `json:"values"`
	SecretFields []string       `json:"secret_fields"`
	KeyFields    []string       `json:"private_key_fields"`
	Injectors    map[string]any `json:"injectors"`
}

type handedArtifacts struct {
	EnvironmentVars   map[string]string  `json:"environment_vars"`
	CustomCredentials []handedCredential `json:"custom_credentials"`
}

func (f *customHandout) handed(t *testing.T) (handedArtifacts, string) {
	t.Helper()
	f.mint(t)
	code, body := f.get(t)
	if code != http.StatusOK {
		t.Fatalf("artifacts: %d %s, want 200", code, body)
	}
	var artifacts handedArtifacts
	if err := json.Unmarshal([]byte(body), &artifacts); err != nil {
		t.Fatal(err)
	}
	return artifacts, body
}

func TestCustomCredentialHandout_ReachesTheCurrentAttemptOnly(t *testing.T) {
	f := newCustomHandout(t)
	const injectors = `{"env":{"SERVICE_TOKEN":"{{ token }}"},"extra_vars":{"service":{"address":"{{ address }}"}},"file":{"template.cert":"{{ token }}"}}`
	credential, credentialType := f.custom(t, "service", injectors)
	artifacts, body := f.handed(t)

	var wantInjectors map[string]any
	if err := json.Unmarshal([]byte(injectors), &wantInjectors); err != nil {
		t.Fatal(err)
	}
	want := []handedCredential{{
		Name: credential.Name, Type: credentialType.Name, SecretFields: []string{"token", "spare"}, KeyFields: []string{"note"}, Injectors: wantInjectors,
		// A field without a value is empty, as in AWX, so that a template can name it.
		Values: map[string]any{"address": "https://service.example.test", "token": handedSecret, "note": "", "spare": "", "verify": false},
	}}
	if !reflect.DeepEqual(artifacts.CustomCredentials, want) {
		t.Errorf("the job is handed %+v, want %+v", artifacts.CustomCredentials, want)
	}
	if got := strings.Count(body, handedSecret); got != 1 {
		t.Errorf("the secret value is %d times in the artifacts, want once", got)
	}

	refused := func(when string) {
		t.Helper()
		if code, body := f.get(t); code == http.StatusOK || strings.Contains(body, handedSecret) || strings.Contains(body, "service.example.test") {
			t.Errorf("%s: %d %s, want a refusal without a value", when, code, body)
		}
	}
	update := func(column string, value any) {
		t.Helper()
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", f.job.ID).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}
	update("attempt", f.job.Attempt+2)
	refused("the token of an earlier attempt")
	update("attempt", f.job.Attempt)
	update("status", models.AnsibleJobStatusSuccessful)
	refused("an ended job")
}

func TestCustomCredentialHandout_Clashes(t *testing.T) {
	setting := func(name string) string { return `{"env":{"` + name + `":"{{ token }}"}}` }
	const platform = "the platform"
	aws := func(t *testing.T, f *customHandout) {
		f.attach(t, &models.AnsibleCredential{Name: "aws-keys", Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: f.sealed(t, "id"), AWSSecretAccessKey: f.sealed(t, "key")})
	}
	awsIdentity := func(t *testing.T, f *customHandout) {
		configuration := &models.AWSOIDCConfiguration{OrganizationID: f.orgA, RoleARN: "arn:aws:iam::000000000000:role/jobs"}
		if err := f.db.Create(configuration).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", configuration.ID).Delete(&models.AWSOIDCConfiguration{}) })
	}
	for _, tt := range []struct {
		name      string
		injectors string
		beside    func(*testing.T, *customHandout)
		want      []string
	}{
		{"a built-in credential's variable", setting("AWS_ACCESS_KEY_ID"), aws, []string{`"aws-keys"`, "AWS_ACCESS_KEY_ID"}},
		{"another custom credential's variable", setting("SHARED"), func(t *testing.T, f *customHandout) { f.custom(t, "second", setting("SHARED")) }, []string{`"second"`, "SHARED"}},
		{"another custom credential's extra variable", `{"extra_vars":{"shared":1}}`, func(t *testing.T, f *customHandout) { f.custom(t, "second", `{"extra_vars":{"shared":2}}`) }, []string{`"second"`, "shared"}},
		{"a variable of the job's per-run identity", setting("AWS_ROLE_ARN"), awsIdentity, []string{platform, "AWS_ROLE_ARN"}},
		{"a variable the executor derives from that identity", setting("AWS_WEB_IDENTITY_TOKEN_FILE"), awsIdentity, []string{platform, "AWS_WEB_IDENTITY_TOKEN_FILE"}},
		{"the subscription of the organization's identity", setting("AZURE_SUBSCRIPTION_ID"), func(t *testing.T, f *customHandout) { f.organizationAzure(t) }, []string{platform, "AZURE_SUBSCRIPTION_ID"}},
		{"another variable of an identity binding", setting("AZURE_CLIENT_ID"), func(t *testing.T, f *customHandout) {
			f.selectOnProject(t, f.subscriptionBinding(t, bindingSubscription).ID)
		}, []string{platform, "AZURE_CLIENT_ID"}},
		{"a token file beside an Azure credential used in place of a binding", setting("AZURE_FEDERATED_TOKEN_FILE"), func(t *testing.T, f *customHandout) {
			f.selectOnProject(t, f.subscriptionBinding(t, bindingSubscription).ID)
			f.attach(t, &models.AnsibleCredential{Name: "azure-secret", Type: models.CredentialTypeAzure, AzureTenantID: "tenant", AzureClientID: workloadClient, AzureClientSecret: f.sealed(t, "secret")})
		}, []string{platform, "AZURE_FEDERATED_TOKEN_FILE"}},
		{"a variable of every job", setting("KRB5CCNAME"), nil, []string{platform, "KRB5CCNAME"}},
		{"a reserved extra variable", `{"extra_vars":{"stackweaver_job_id":1}}`, nil, []string{platform, "stackweaver_job_id"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newCustomHandout(t)
			if tt.beside != nil {
				tt.beside(t, f)
			}
			f.custom(t, "first", tt.injectors)
			f.fails(t, append(tt.want, `"first"`)...)
		})
	}
	t.Run("the same variables in a job without that identity", func(t *testing.T) {
		f := newCustomHandout(t)
		f.custom(t, "first", `{"env":{"AWS_ROLE_ARN":"a","VAULT_TOKEN":"b","AZURE_CLIENT_ID":"c"}}`)
		if artifacts, _ := f.handed(t); len(artifacts.CustomCredentials) != 1 {
			t.Errorf("the job is handed %+v, want its credential", artifacts.CustomCredentials)
		}
	})
}

// The subscription of a job's identity binding gives way to a credential that sets one.
func TestCustomCredentialHandout_BindingSubscription(t *testing.T) {
	f := newCustomHandout(t)
	f.selectOnProject(t, f.subscriptionBinding(t, bindingSubscription).ID)
	f.custom(t, "subscription", `{"env":{"AZURE_SUBSCRIPTION_ID":"{{ address }}"}}`)
	artifacts, body := f.handed(t)
	if _, set := artifacts.EnvironmentVars["AZURE_SUBSCRIPTION_ID"]; set || strings.Contains(body, bindingSubscription) {
		t.Errorf("the job is handed the binding's subscription: %s", body)
	}
	if len(artifacts.CustomCredentials) != 1 || !reflect.DeepEqual(artifacts.CustomCredentials[0].Injectors, map[string]any{"env": map[string]any{"AZURE_SUBSCRIPTION_ID": "{{ address }}"}}) {
		t.Errorf("the job is handed %+v, want the credential that sets the subscription", artifacts.CustomCredentials)
	}
}

func TestCustomCredentialHandout_FailsClosed(t *testing.T) {
	const injectors = `{"env":{"SERVICE_TOKEN":"{{ token }}"}}`
	update := func(t *testing.T, f *customHandout, model any, id uuid.UUID, column string, value any) {
		t.Helper()
		if err := f.db.Model(model).Where("id = ?", id).Update(column, value).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a type of another organization", func(t *testing.T) {
		f := newCustomHandout(t)
		credential, _ := f.custom(t, "service", injectors)
		neighbour := &models.Organization{ID: uuid.New(), Name: "handout-neighbour-" + uuid.NewString()[:8]}
		t.Cleanup(func() {
			f.db.Where("name = ?", neighbour.Name).Delete(&models.ReservedOrganizationName{})
			f.db.Where("id = ?", neighbour.ID).Delete(&models.Organization{})
		})
		if err := f.db.Create(neighbour).Error; err != nil {
			t.Fatal(err)
		}
		foreign := f.credentialType(t, neighbour.ID, "foreign", injectors)
		// The foreign key refuses this pair, so it is stored past it, which only a superuser can do.
		point := func(typeID *uuid.UUID) {
			if err := f.db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Exec("SET LOCAL session_replication_role = replica").Error; err != nil {
					return err
				}
				return tx.Model(&models.AnsibleCredential{}).Where("id = ?", credential.ID).Update("credential_type_id", typeID).Error
			}); err != nil {
				t.Error(err)
			}
		}
		// The credential goes before the type it points at.
		t.Cleanup(func() { point(nil) })
		point(&foreign.ID)
		if message := f.fails(t, `"service"`, "credential type does not exist"); strings.Contains(message, "foreign") {
			t.Errorf("the message %q names the other organization's type", message)
		}
	})
	t.Run("a secret that does not decrypt", func(t *testing.T) {
		f := newCustomHandout(t)
		credential, credentialType := f.custom(t, "service", injectors)
		update(t, f, &models.AnsibleCredential{}, credential.ID, "secret_inputs", models.JobSecretVars{"token": "not-sealed-" + handedSecret})
		f.fails(t, `"service"`, credentialType.Name, `"token"`)
	})
	t.Run("an ad hoc command", func(t *testing.T) {
		f := newCustomHandout(t)
		f.custom(t, "service", injectors)
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", f.job.ID).
			Updates(map[string]any{"job_type": models.AnsibleJobTypeAdHoc, "module": "ping", "playbook_id": nil}).Error; err != nil {
			t.Fatal(err)
		}
		f.fails(t, "ad hoc", "custom type")
	})
	t.Run("a superseded attempt fails nothing", func(t *testing.T) {
		f := newCustomHandout(t)
		credential, _ := f.custom(t, "service", injectors)
		update(t, f, &models.AnsibleCredential{}, credential.ID, "secret_inputs", models.JobSecretVars{"token": "broken"})
		f.mint(t)
		update(t, f, &models.AnsibleJob{}, f.job.ID, "attempt", f.job.Attempt+2)
		if code, body := f.get(t); code != http.StatusForbidden {
			t.Errorf("an earlier attempt's token: %d %s, want 403", code, body)
		}
		if job := f.stored(t); job.Status != models.AnsibleJobStatusRunning {
			t.Errorf("the job is %s, want it still running", job.Status)
		}
	})
}

// A job that names a credential it may not use fails when its artifacts are asked for, and only the attempt
// that still holds it can say so: it may have changed hands while the answer was prepared.
func TestAnsibleJobCredentials_FailTheJobOfItsAttempt(t *testing.T) {
	newJob := func(t *testing.T) *customHandout {
		t.Helper()
		f := newCustomHandout(t)
		credential := f.attach(t, &models.AnsibleCredential{Name: "machine", Type: models.CredentialTypeMachineSSH})
		neighbour := &models.Organization{ID: uuid.New(), Name: "handout-neighbour-" + uuid.NewString()[:8]}
		if err := f.db.Create(neighbour).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_credential_id = ?", credential.ID)
			f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{})
			f.db.Where("name = ?", neighbour.Name).Delete(&models.ReservedOrganizationName{})
			f.db.Where("id = ?", neighbour.ID).Delete(&models.Organization{})
		})
		if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", credential.ID).Update("organization_id", neighbour.ID).Error; err != nil {
			t.Fatal(err)
		}
		return f
	}
	t.Run("the attempt that holds it", func(t *testing.T) {
		f := newJob(t)
		f.fails(t, "reading the job's credentials: ", "credential not found")
		if f.stored(t).FinishedAt == nil {
			t.Error("the failed job has no end")
		}
	})
	t.Run("an attempt that lost it meanwhile", func(t *testing.T) {
		f := newJob(t)
		f.mint(t)
		atSnapshotAdmission(t, "artifacts", func() {
			if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", f.job.ID).Update("attempt", f.job.Attempt+2).Error; err != nil {
				t.Error(err)
			}
		})
		if code, body := f.get(t); code != http.StatusForbidden {
			t.Errorf("artifacts: %d %s, want 403", code, body)
		}
		if job := f.stored(t); job.Status != models.AnsibleJobStatusRunning || job.ErrorMessage != "" {
			t.Errorf("the job is %s with %q, want it running", job.Status, job.ErrorMessage)
		}
	})
}

// An executor whose request timed out asks again while the first request is still answered. One of the two
// fails the job, and the other finds it finished: neither waits for a lock the other holds.
func TestAnsibleJobCredentials_OverlappingHandoutsOfOneClaim(t *testing.T) {
	f := newCustomHandout(t)
	credential, _ := f.custom(t, "service", `{"env":{"SERVICE_TOKEN":"{{ token }}"}}`)
	if err := f.db.Model(&models.AnsibleCredential{}).Where("id = ?", credential.ID).
		Update("secret_inputs", models.JobSecretVars{"token": "broken"}).Error; err != nil {
		t.Fatal(err)
	}
	f.mint(t)

	// Both have prepared their answer before either locks the job, and one that has read the job under a
	// lock goes on when the other has as well, or cannot.
	var prepared, locked sync.WaitGroup
	prepared.Add(2)
	locked.Add(2)
	within := func(group *sync.WaitGroup, limit time.Duration) {
		group.Done()
		done := make(chan struct{})
		go func() { group.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(limit):
		}
	}
	snapshotAdmissionCheckpoint = func(_ context.Context, at string) {
		if at == "artifacts" {
			within(&prepared, 10*time.Second)
		}
	}
	t.Cleanup(func() { snapshotAdmissionCheckpoint = nil })
	const callback = "test:after_the_first_lock"
	var reads atomic.Int32
	if err := f.db.Callback().Query().After("gorm:query").Register(callback, func(tx *gorm.DB) {
		sql := tx.Statement.SQL.String()
		if strings.Contains(sql, `FROM "ansible_jobs"`) && strings.Contains(sql, " FOR ") && reads.Add(1) <= 2 {
			within(&locked, time.Second)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Callback().Query().Remove(callback) })

	var codes [2]int
	var bodies [2]string
	var requests sync.WaitGroup
	for i := range codes {
		requests.Go(func() { codes[i], bodies[i] = f.get(t) })
	}
	requests.Wait()
	if codes[0] > codes[1] {
		codes[0], codes[1], bodies[0], bodies[1] = codes[1], codes[0], bodies[1], bodies[0]
	}
	if codes != [2]int{http.StatusForbidden, http.StatusConflict} {
		t.Fatalf("the handouts answered %d %s and %d %s, want 403 and 409", codes[0], bodies[0], codes[1], bodies[1])
	}
	if !strings.Contains(bodies[0], runnercontract.ErrorCodeJobTerminal) || !strings.Contains(bodies[1], "service") {
		t.Errorf("the refusals are %s and %s", bodies[0], bodies[1])
	}
	if job := f.stored(t); job.Status != models.AnsibleJobStatusFailed || !strings.Contains(job.ErrorMessage, "service") {
		t.Errorf("the job is %s with %q, want it failed for its credential", job.Status, job.ErrorMessage)
	}
}
