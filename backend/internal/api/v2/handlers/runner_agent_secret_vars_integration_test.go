// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job's sensitive variables leave the API only in its job-token artifacts, decrypted.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestJobArtifacts_SensitiveVariables

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

func TestJobArtifacts_SensitiveVariablesReachOnlyTheExecutor(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouterWithCrypto(t)

	cs, err := crypto.NewCryptoService(secretVarsTestKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cs.Encrypt(`"s3cret-value"`)
	if err != nil {
		t.Fatal(err)
	}
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(map[string]any{
		"extra_vars":        models.JobExtraVars{"region": "eu-west"},
		"secret_extra_vars": models.JobSecretVars{"db_password": sealed},
	}).Error; err != nil {
		t.Fatalf("storing the job's variables: %v", err)
	}
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}

	rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts: status %d (%s)", rec.Code, rec.Body.String())
	}
	var arts struct {
		ExtraVars       map[string]any `json:"extra_vars"`
		SecretExtraVars []string       `json:"secret_extra_vars"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &arts); err != nil {
		t.Fatalf("decoding the artifacts: %v", err)
	}
	if arts.ExtraVars["db_password"] != "s3cret-value" || arts.ExtraVars["region"] != "eu-west" {
		t.Errorf("artifacts extra_vars = %v, want the decrypted db_password and region", arts.ExtraVars)
	}
	// The executor hides the values of these, and only these, in what the job reports.
	if !slices.Equal(arts.SecretExtraVars, []string{"db_password"}) {
		t.Errorf("artifacts secret_extra_vars = %v, want db_password alone", arts.SecretExtraVars)
	}
}

func TestJobArtifacts_SensitiveNumbersReachTheExecutorFileAfterRelaunch(t *testing.T) {
	f := setupJobVariablesRunWith(t, setupAgentPrepFixture(t))
	cs, err := crypto.NewCryptoService(secretVarsTestKey)
	if err != nil {
		t.Fatal(err)
	}
	_, server := newExtraVarsExecutorServer(t, f, cs)
	const want = `{"values":[9007199254740993,1.50,1.230e-5]}`
	var secret any
	if err := jsonexact.Unmarshal([]byte(want), &secret); err != nil {
		t.Fatal(err)
	}
	original, err := f.jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, InventoryID: f.inventory, PlaybookID: f.playbook.ID, AgentPoolID: &f.poolA,
		SecretExtraVars: map[string]any{"numeric_secret": secret},
	})
	if err != nil {
		t.Fatalf("launching the job: %v", err)
	}

	check := func(t *testing.T, id uuid.UUID) {
		t.Helper()
		stored := f.job(t, "id = ?", id)
		if _, plain := stored.ExtraVars["numeric_secret"]; plain || stored.SecretExtraVars["numeric_secret"] == "" {
			t.Fatal("the job should store numeric_secret only as an encrypted value")
		}
		rec := authzRequest(t, f.api, http.MethodGet, "/ansible/jobs/"+id.String(), f.ada, nil)
		var doc struct {
			Data struct {
				Attributes struct {
					ExtraVars map[string]json.RawMessage `json:"extra-vars"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("reading the public job: status %d, %v", rec.Code, err)
		}
		masked, err := json.Marshal(models.EncryptedPlaceholder)
		if err != nil || string(doc.Data.Attributes.ExtraVars["numeric_secret"]) != string(masked) ||
			strings.Contains(rec.Body.String(), "9007199254740993") {
			t.Fatal("the public job should show only the placeholder for numeric_secret")
		}
		token := "job-" + id.String()
		f.claim(t, id, "a1", token)
		file := readExecutorExtraVars(t, server.URL, token, f.runnerA1.ID.String(), id.String())
		if string(file["numeric_secret"]) != want {
			t.Error("numeric_secret in the executor file lost its exact numeric tokens")
		}
	}
	t.Run("original", func(t *testing.T) { check(t, original.ID) })

	relaunch, err := f.jobs.RelaunchJob(t.Context(), original.ID, &f.ada)
	if err != nil {
		t.Fatalf("relaunching the job: %v", err)
	}
	t.Run("relaunch", func(t *testing.T) { check(t, relaunch.ID) })
}

// seedSecretJob seeds a job claimed by runner a1 that holds one sensitive variable.
func (f *agentPrepFixture) seedSecretJob(t *testing.T) *models.AnsibleJob {
	t.Helper()
	cs, err := crypto.NewCryptoService(secretVarsTestKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cs.Encrypt(`"s3cret-value"`)
	if err != nil {
		t.Fatal(err)
	}
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).
		Update("secret_extra_vars", models.JobSecretVars{"db_password": sealed}).Error; err != nil {
		t.Fatalf("storing the job's sensitive variable: %v", err)
	}
	return job
}

func TestJobArtifacts_SensitiveVariablesNeedTheJobsCurrentToken(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouterWithCrypto(t)
	job := f.seedSecretJob(t)
	other := f.seedJob(t, nil, f.runnerA1)
	path := "/api/v2/runner/jobs/" + job.ID.String() + "/artifacts"

	// The launcher's own token, whether or not it declared the job-token capability.
	if rec := runnerDo(t, r, "a1", http.MethodGet, path, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "s3cret-value") {
		t.Errorf("the launcher's token: status %d, want 403 without the value (%s)", rec.Code, rec.Body.String())
	}
	// Another job's token.
	if code, _ := f.mintJobToken(t, r, svc, "a1", other.ID.String(), "other"); code != http.StatusOK {
		t.Fatalf("mint for the other job: %d", code)
	}
	if rec := runnerDo(t, r, "other", http.MethodGet, path, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "s3cret-value") {
		t.Errorf("another job's token: status %d, want 403 without the value (%s)", rec.Code, rec.Body.String())
	}
	// The job's own token, once a later attempt exists.
	if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("attempt", gorm.Expr("attempt + 1")).Error; err != nil {
		t.Fatal(err)
	}
	if rec := runnerDo(t, r, "job", http.MethodGet, path, nil); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "s3cret-value") {
		t.Errorf("a superseded attempt's token: status %d, want 403 without the value (%s)", rec.Code, rec.Body.String())
	}
}

// A launcher that registered without the job-token capability reaches a job's other artifacts
// with its own token, as before, but not one whose job holds sensitive variables.
func TestJobArtifacts_ALegacyLauncherTokenGetsNoSensitiveVariables(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, _ := f.jobTokenRouterWithCrypto(t)
	if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("capabilities", gorm.Expr("'[]'::jsonb")).Error; err != nil {
		t.Fatalf("clearing the launcher's capabilities: %v", err)
	}
	// A launcher token reaches no job data at all (#1276, D4), sensitive or not.
	plain := f.seedJob(t, nil, f.runnerA1)
	if rec := runnerDo(t, r, "a1", http.MethodGet, "/api/v2/runner/jobs/"+plain.ID.String()+"/artifacts", nil); rec.Code != http.StatusForbidden {
		t.Errorf("a plain job's artifacts with a legacy launcher token: status %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	job := f.seedSecretJob(t)
	rec := runnerDo(t, r, "a1", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "s3cret-value") {
		t.Errorf("a legacy launcher token: status %d, want 403 without the value (%s)", rec.Code, rec.Body.String())
	}
}
