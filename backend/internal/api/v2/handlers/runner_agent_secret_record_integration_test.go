// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func artifactTestKeyring(t *testing.T) *crypto.Keyring {
	t.Helper()
	ring, err := crypto.NewKeyring(secretVarsTestKey)
	if err != nil {
		t.Fatal("creating the artifact test keyring")
	}
	return ring
}

func TestArtifactSecretRecordTracksAnswers(t *testing.T) {
	f, runID, token := setupOrderedRegistryClaim(t, true)
	// At quota, an admitted run still gets its artifacts and their recorded inputs.
	const quota = 1024
	require.NoError(t, f.db.Model(&models.Organization{}).Where("id = ?", f.orgA).UpdateColumn("storage_quota", quota).Error)
	snapshot := models.OrganizationStorageSnapshot{OrganizationID: f.orgA, TotalBytes: quota, MeasuredAt: new(time.Now())}
	require.NoError(t, f.db.Create(&snapshot).Error)
	t.Cleanup(func() { require.NoError(t, f.db.Delete(&snapshot).Error) })
	f.handler.registryHost = ""
	setMirror := func(password, host string) {
		f.handler.SetMirror(&runnercontract.Mirror{HTTPSProxy: "https://user:" + password + "@" + host})
	}
	setMirror("initial-mirror-secret", "first.example.test")
	keyring := f.handler.cryptoService
	f.handler.variableService = variable.NewServiceWithKeyring(repository.NewVariableRepository(f.db), nil, repository.NewWorkspaceRepository(f.db), nil, keyring)
	var run models.Run
	if err := f.db.Omit("plan_output").Take(&run, "id = ?", runID).Error; err != nil {
		t.Fatal("reading the claimed run")
	}

	tf := &models.Variable{WorkspaceID: run.WorkspaceID, Category: "terraform", Key: "secret_text", Value: "plan-cafe\u0301", Sensitive: true}
	alias := &models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: "TF_VAR_secret_env", Value: `{ password = "env-secret" }`, Sensitive: true}
	quoted := &models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: "TF_VAR_quoted", Value: `"quoted-secret"`, Sensitive: true}
	envText := &models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: "TF_VAR_env_text", Value: "env-cafe\u0301", Sensitive: true}
	plain := &models.Variable{WorkspaceID: run.WorkspaceID, Category: "terraform", Key: "ordinary", Value: "ordinary-fixture"}
	for _, input := range []*models.Variable{tf, alias, quoted, envText, plain} {
		if err := f.db.Create(input).Error; err != nil {
			t.Fatal("creating the run input fixture")
		}
		t.Cleanup(func() {
			if err := f.db.Delete(input).Error; err != nil {
				t.Error("deleting the run input fixture")
			}
		})
	}
	for name, hcl := range map[string]string{
		"secret_env": `["override-secret"]`, "new_input": `"unmarked-secret"`,
	} {
		sealed, err := repository.SealRunVariable(keyring, name, hcl)
		if err != nil {
			t.Fatal("sealing an HCL input fixture")
		}
		sealed.RunID = runID
		if err := f.db.Create(&sealed).Error; err != nil {
			t.Fatal("creating an HCL input fixture")
		}
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	signingKey, err := oidc.NewSigningKey()
	if err != nil {
		t.Fatal("creating the fixture's signing key")
	}
	aws := models.AWSOIDCConfiguration{OrganizationID: f.orgA, RoleARN: "arn:aws:iam::123456789012:role/test-" + uuid.NewString()[:8]}
	if err := f.db.Create(&aws).Error; err != nil {
		t.Fatal("creating an identity configuration fixture")
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&aws).Error; err != nil {
			t.Error("deleting the identity configuration fixture")
		}
	})
	f.handler.SetOIDCServices(nil, repository.NewAWSOIDCConfigurationRepository(f.db), nil, nil, oidc.NewTokenService(signingKey, "https://stackweaver.example.test"))

	path := "/jobs/" + runID + "/artifacts"
	readRecord := func(phase string) []repository.JobSecretEntry {
		t.Helper()
		entries, known, err := repository.ReadRunSecretRecord(t.Context(), f.db, keyring, f.orgA, runID, phase)
		if err != nil || !known {
			t.Fatal("successful artifacts answer has no known record")
		}
		return entries
	}
	readAnswers := func(rec *httptest.ResponseRecorder) runnercontract.TofuArtifacts {
		t.Helper()
		var answer runnercontract.TofuArtifacts
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil {
			t.Fatalf("reading artifact response, status %d", rec.Code)
		}
		return answer
	}
	expect := func(entries []repository.JobSecretEntry, value string, class repository.JobSecretClass) {
		t.Helper()
		if value == "" || !slices.ContainsFunc(entries, func(entry repository.JobSecretEntry) bool {
			return entry.Value == value && entry.Class == class
		}) {
			t.Fatal("artifact value is absent from the record or has the wrong class")
		}
	}

	requests := make(chan *httptest.ResponseRecorder, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			requests <- f.do(t, token.Token, http.MethodGet, path, nil)
		}()
	}
	close(start)
	first, repeated := readAnswers(<-requests), readAnswers(<-requests)
	entries := readRecord("plan")
	if first.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"] == repeated.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"] {
		t.Fatal("parallel answers did not mint distinct workload identity tokens")
	}
	checkMirror := func(answer runnercontract.TofuArtifacts, host string, entries []repository.JobSecretEntry) {
		t.Helper()
		if answer.Mirror == nil || answer.Mirror.HTTPSProxy != "https://"+host {
			t.Fatal("artifacts did not hand out the proxy address with its credentials removed")
		}
		for _, entry := range entries {
			if strings.Contains(entry.Value, "-mirror-secret") {
				t.Fatal("record contains a deployment proxy credential that the runner did not receive")
			}
		}
	}
	for _, answer := range []runnercontract.TofuArtifacts{first, repeated} {
		checkMirror(answer, "first.example.test", entries)
		expect(entries, answer.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"], repository.JobSecret)
		expect(entries, answer.EnvironmentVars["TF_VAR_secret_env"], repository.JobSecret)
		if answer.EnvironmentVars[envText.Key] != envText.Value {
			t.Fatal("artifact response changed the environment variable")
		}
		expect(entries, answer.EnvironmentVars[envText.Key], repository.JobSecret)
		expect(entries, answer.Variables["new_input"], repository.JobSecretUnmarked)
		// The run's output hides what the record marks as secret, and nothing else.
		for _, value := range []string{
			answer.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"], answer.EnvironmentVars[envText.Key],
			"env-café", "plan-café", "override-secret", "env-secret", "quoted-secret",
		} {
			if !slices.Contains(answer.SensitiveValues, value) {
				t.Fatal("the answer does not name a secret input as sensitive")
			}
		}
		for _, value := range []string{plain.Value, "unmarked-secret", ""} {
			if slices.Contains(answer.SensitiveValues, value) {
				t.Fatal("the answer names an ordinary input as sensitive")
			}
		}
	}
	if !slices.Contains(entries, repository.JobSecretEntry{Name: envText.Key, Value: "env-café", Class: repository.JobSecret}) {
		t.Fatal("the record is missing the normalized TF_VAR value")
	}
	for _, value := range []string{"plan-café", "override-secret", "env-secret", "quoted-secret"} {
		expect(entries, value, repository.JobSecret)
	}
	expect(entries, "unmarked-secret", repository.JobSecretUnmarked)
	if slices.ContainsFunc(entries, func(entry repository.JobSecretEntry) bool { return entry.Name == plain.Key }) {
		t.Fatal("the record includes an ordinary workspace variable")
	}

	next := func(phase string, status models.RunStatus, attempt int, value string) runnercontract.JobToken {
		t.Helper()
		if err := f.db.Model(tf).UpdateColumn("value", value).Error; err != nil {
			t.Fatal("changing the test input between handouts")
		}
		if err := f.db.Model(&run).Updates(map[string]any{
			"status": status, "attempt": attempt, "claimed_phase": phase,
			"claimed_run_type": phase, "phase_attempt": 1, "dispatched_at": time.Now(),
		}).Error; err != nil {
			t.Fatal("advancing the fixture's claim")
		}
		rec := f.do(t, f.token, http.MethodPost, "/jobs/"+runID+"/token", nil)
		var fresh runnercontract.JobToken
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &fresh) != nil || fresh.Token == "" {
			t.Fatalf("minting job token for the new claim, status %d", rec.Code)
		}
		return fresh
	}
	retry := next("plan", models.RunStatusPlanning, 2, "retried-plan-input")
	setMirror("retried-mirror-secret", "retry.example.test")
	answer := readAnswers(f.do(t, retry.Token, http.MethodGet, path, nil))
	entries = readRecord("plan")
	checkMirror(answer, "retry.example.test", entries)
	expect(entries, "plan-café", repository.JobSecret)
	expect(entries, answer.Variables[tf.Key], repository.JobSecret)
	expect(entries, answer.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"], repository.JobSecret)

	apply := next("apply", models.RunStatusApplying, 3, "apply-only-input")
	setMirror("apply-mirror-secret", "apply.example.test")
	f.handler.registryHost = "registry.example.test"
	answer = readAnswers(f.do(t, apply.Token, http.MethodGet, path, nil))
	if answer.Registry == nil || len(answer.Registry.Hosts) != 1 {
		t.Fatal("apply did not receive its registry credential")
	}
	entries = readRecord("apply")
	checkMirror(answer, "apply.example.test", entries)
	expect(entries, answer.Variables[tf.Key], repository.JobSecret)
	expect(entries, answer.Registry.Hosts[0].Token, repository.JobSecret)
	if !slices.Contains(answer.SensitiveValues, "apply-only-input") {
		t.Fatal("the apply's answer does not name its secret input as sensitive")
	}
	// The apply works with the values its plan was made with, which the workspace has replaced since.
	if !slices.Contains(answer.SensitiveValues, "retried-plan-input") || slices.Contains(answer.SensitiveValues, "unmarked-secret") {
		t.Fatal("the apply's answer does not name exactly its plan's secret inputs as sensitive")
	}
	expect(entries, answer.EnvironmentVars["AWS_WEB_IDENTITY_TOKEN"], repository.JobSecret)
	if slices.ContainsFunc(entries, func(entry repository.JobSecretEntry) bool { return entry.Value == "retried-plan-input" }) {
		t.Fatal("the apply record includes a value handed out only to the plan")
	}
}

func TestArtifactSecretRecordWriteFailureRefusesAnswer(t *testing.T) {
	f, runID, token := setupOrderedRegistryClaim(t, false)
	path := "/jobs/" + runID + "/artifacts"
	headers := func(sequence string) map[string]string {
		return map[string]string{runnercontract.ArtifactSequenceHeader: sequence}
	}
	keyring := f.handler.cryptoService
	f.handler.cryptoService = nil
	if rec := f.do(t, token.Token, http.MethodGet, path, nil, headers("1")); rec.Code != http.StatusInternalServerError {
		t.Fatalf("artifacts without a key returned status %d", rec.Code)
	}
	f.handler.cryptoService = keyring
	accepted := registryCredential(t, f.do(t, token.Token, http.MethodGet, path, nil, headers("1")))
	before := f.completionSnapshot(t, "runs", runID)

	callback := f.db.Callback().Update()
	name := "refuse-record-" + uuid.NewString()
	seen := false
	if err := callback.Before("gorm:update").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table == "job_secret_records" {
			seen = true
			_ = tx.AddError(errors.New("injecting a secret record write failure"))
		}
	}); err != nil {
		t.Fatal("registering the write failure")
	}
	rec := f.do(t, token.Token, http.MethodGet, path, nil, headers("2"))
	if err := callback.Remove(name); err != nil {
		t.Fatal("removing the write failure")
	}
	if !seen || rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), accepted) {
		t.Errorf("the injected write did not safely refuse artifacts, status %d", rec.Code)
	}
	if after := f.completionSnapshot(t, "runs", runID); before != after {
		t.Error("the refused handout changed the claim or registry credential state")
	}
	if _, err := f.keys.VerifyAPIKey(accepted); err != nil {
		t.Error("the refused handout revoked the accepted registry credential")
	}
}

func TestArtifactSecretRecordRefusesUnavailablePreviousKey(t *testing.T) {
	f, runID, token := setupOrderedRegistryClaim(t, false)
	path := "/jobs/" + runID + "/artifacts"
	headers := func(sequence string) map[string]string {
		return map[string]string{runnercontract.ArtifactSequenceHeader: sequence}
	}
	accepted := registryCredential(t, f.do(t, token.Token, http.MethodGet, path, nil, headers("1")))
	other, err := crypto.NewKeyring(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := other.Encrypt("[]")
	if err != nil {
		t.Fatal(err)
	}
	record := f.db.Model(&models.JobSecretRecord{}).Where("run_id = ? AND phase = 'plan'", runID)
	if result := record.UpdateColumn("entries", sealed); result.Error != nil || result.RowsAffected != 1 {
		t.Fatalf("substituting a record with an unavailable key: %v, %d rows", result.Error, result.RowsAffected)
	}
	entries, known, err := repository.ReadRunSecretRecord(t.Context(), f.db, f.handler.cryptoService, f.orgA, runID, "plan")
	if known || entries != nil || !errors.Is(err, crypto.ErrKeyNotHeld) {
		t.Fatal("reading a record sealed with the unavailable key did not report it as unknown")
	}

	before := f.completionSnapshot(t, "runs", runID)
	rec := f.do(t, token.Token, http.MethodGet, path, nil, headers("2"))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), `"registry"`) {
		t.Errorf("artifacts returned a handout for an unreadable record, status %d", rec.Code)
	}
	if after := f.completionSnapshot(t, "runs", runID); before != after {
		t.Error("the refusal changed the claim or registry credential state")
	}
	if _, err := f.keys.VerifyAPIKey(accepted); err != nil {
		t.Error("the refusal revoked the accepted registry credential")
	}
}
