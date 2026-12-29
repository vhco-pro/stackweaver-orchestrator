// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
)

func TestRunnerMutationAdmission_RequiresVerifiedPreparation(t *testing.T) {
	f := setupAgentPrepFixture(t)
	router, keys := f.jobDataRouter(t)
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "apply-job"); code != http.StatusOK {
		t.Fatalf("minting apply job token: status %d", code)
	}

	path := "/api/v2/runner/jobs/" + run.ID + "/admit-mutation"
	for _, tt := range []struct {
		name string
		key  string
		want int
	}{
		{name: "launcher token", key: "a1", want: http.StatusForbidden},
		{name: "worker without verified preparation", key: "apply-job", want: http.StatusConflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := runnerDo(t, router, tt.key, http.MethodPost, path, map[string]any{})
			if got.Code != tt.want {
				t.Fatalf("admission: status %d, want %d", got.Code, tt.want)
			}
		})
	}
}

type admissionTestAuthority struct {
	key   ed25519.PublicKey
	ready func() bool
}

func (a *admissionTestAuthority) Key(_ context.Context, _, _ uuid.UUID, driver, authorityID string) ed25519.PublicKey {
	if driver != "docker" || authorityID != "test-authority" {
		return nil
	}
	return a.key
}

func (a *admissionTestAuthority) Ready(_ context.Context, _ runnercontract.MutationPreparation) bool {
	return a.ready == nil || a.ready()
}

func TestRunnerMutationAdmission_VerifiedExactAttempt(t *testing.T) {
	testVerifiedMutation(t, []string{"TFC_RUN_ID"}, false, false)
}

func testVerifiedMutation(t *testing.T, names []string, hcl, runOverride bool) {
	t.Helper()
	testMutationPreparation(t, names, hcl, runOverride, "")
}

func testMutationPreparation(t *testing.T, names []string, hcl, runOverride bool, refusal string) {
	t.Helper()
	f := setupAgentPrepFixture(t)
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := &admissionTestAuthority{key: pub}
	var mutationAuthority MutationAdmissionAuthority = authority
	if refusal == "before artifacts unguarded" {
		mutationAuthority = nil
	}
	router, keys := f.jobDataRouterWithMutationAuthority(t, mutationAuthority)
	run := f.seedRun(t, f.runnerA1)
	if slices.Contains(names, "TFC_RUN_ID") {
		if err := f.db.Model(run).Updates(map[string]any{
			"operation": models.RunOperationPlanAndApply, "claimed_phase": "plan",
			"claimed_run_type": "plan", "phase_attempt": 1, "dispatched_at": time.Now(),
		}).Error; err != nil {
			t.Fatal(err)
		}
	}
	setEngineWorkspaceVersion(t, f.db, run, "1.9.2")
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatalf("minting plan job token: status %d", code)
	}
	if err := f.db.Create(&models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: "TF_VAR_TFC_PROJECT_NAME", Value: "configured"}).Error; err != nil {
		t.Fatal(err)
	}
	planning := collectPlanInputs(t, router, "plan-job", run.ID)
	input := planning.StateInput
	plan := "PK\x03\x04 verified mutation plan"
	invocation, engine := strings.Repeat("a", 64), strings.Repeat("b", 64)
	base := "/api/v2/runner/jobs/" + run.ID
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/plan", strings.NewReader(plan))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Test-Key", "plan-job")
	req.Header.Set(runnercontract.PlanInvocationHeader, invocation)
	req.Header.Set(runnercontract.PlanEngineHeader, engine)
	uploaded := httptest.NewRecorder()
	router.ServeHTTP(uploaded, req)
	if uploaded.Code != http.StatusOK {
		t.Fatalf("uploading saved plan: status %d (%s)", uploaded.Code, uploaded.Body.String())
	}
	original := planning.GeneratedTFCEnvironment["TFC_WORKSPACE_NAME"]
	if slices.Contains(names, "TFC_RUN_ID") {
		report := runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Attempt: 1, Phase: "plan", Status: "completed",
			HasChanges: true, ResourceAdditions: 1, GeneratedTFCEnvironment: &planning.GeneratedTFCEnvironment,
		}
		if rec := runnerDo(t, router, "plan-job", http.MethodPost, base+"/complete", report); rec.Code != http.StatusOK {
			t.Fatalf("completing saved plan: status %d (%s)", rec.Code, rec.Body)
		}
		if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("name", original+"-renamed").Error; err != nil {
			t.Fatal(err)
		}
	}
	setEngineWorkspaceVersion(t, f.db, run, "1.9.4")
	f.startSavedPlanApply(t, router, keys, run.ID)
	attempt := 2
	if strings.HasSuffix(refusal, "requeued") {
		attempt++
		repo := repository.NewRunRepository(f.db)
		if err := f.db.Model(run).Updates(map[string]any{"status": models.RunStatusErrored, "error_message": repository.LostDuringApply}).Error; err != nil {
			t.Fatal(err)
		}
		if ok, err := repo.RequeueLostApply(run.ID); err != nil || !ok {
			t.Fatalf("requeue lost apply = %v, %v", ok, err)
		}
		if ok, err := repo.ClaimForDispatch(run.ID); err != nil || !ok {
			t.Fatalf("claim requeued apply = %v, %v", ok, err)
		}
		if err := f.db.Model(run).Update("runner_id", f.runnerA1.ID).Error; err != nil {
			t.Fatal(err)
		}
		if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "apply-job"); code != http.StatusOK {
			t.Fatalf("minting requeued apply token: status %d", code)
		}
	}
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{
		"placement_driver": "docker", "placement_placement_id": "job-attempt-2",
	}).Error; err != nil {
		t.Fatal(err)
	}
	if refusal != "" {
		var claimed models.Run
		if err := f.db.Take(&claimed, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := repository.NewApplyAttemptRepository(f.db).Open(t.Context(), &claimed, f.orgA, f.runnerA1.ID, time.Hour, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if strings.HasPrefix(refusal, "before artifacts") {
		state := []byte(`{"version":4,"serial":1,"lineage":"stale-plan","resources":[]}`)
		version := models.StateVersion{WorkspaceID: run.WorkspaceID, Version: 1, Size: int64(len(state))}
		if err := f.db.Create(&version).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := f.db.Delete(&version).Error; err != nil {
				t.Error(err)
			}
		})
		if err := f.jobDataStore.Put(t.Context(), version.ObjectKey(), state); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, base+"/artifacts", nil)
		req.Header.Set("X-Test-Key", "apply-job")
		req.Header.Set(runnercontract.MutationPreparationHeader, "1")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Saved Plan State Changed") {
			t.Fatalf("fetching stale artifacts = HTTP %d: %s", rec.Code, rec.Body.String())
		}
		report := runnercontract.JobCompleteRequest{
			RunnerID: f.runnerA1.ID.String(), Status: "failed", Attempt: attempt, Phase: "apply", ErrorMessage: "artifact fetch refused",
		}
		wantStatus, wantCode := models.RunStatusDiscarded, http.StatusForbidden
		if refusal == "before artifacts requeued" {
			wantStatus, wantCode = models.RunStatusErrored, http.StatusOK
		}
		if rec := runnerDo(t, router, "apply-job", http.MethodPost, base+"/complete", report); rec.Code != wantCode {
			t.Errorf("failure report = HTTP %d, want %d", rec.Code, wantCode)
		}
		var stored models.Run
		if err := f.db.Take(&stored, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.Status != wantStatus || (wantStatus == models.RunStatusDiscarded && stored.StatusDetail != repository.StalePlanDetail) {
			t.Errorf("stale run = %s, %q, want %s", stored.Status, stored.StatusDetail, wantStatus)
		}
		if wantStatus == models.RunStatusDiscarded {
			wantApplyNeverStarted(t, f.db, run.ID, attempt)
		}
		return
	}
	key := f.keys["apply-job"]
	value := "current"
	if hcl {
		value = "[42]"
	}
	for name, input := range map[string]string{"token": value, "ordinary": "one", "disabled": "two", "shadowed": "three"} {
		if err := f.db.Create(&models.Variable{WorkspaceID: run.WorkspaceID, Category: "terraform", Key: name, Value: input, HCL: hcl && name == "token"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if runOverride {
		value = "{ answer = 42 }"
		sealer, err := crypto.NewCryptoService(secretVarsTestKey)
		if err != nil {
			t.Fatal(err)
		}
		input, err := repository.SealRunVariable(sealer, "token", value)
		if err != nil {
			t.Fatal(err)
		}
		input.RunID = run.ID
		if err := f.db.Create(&input).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := f.db.Create(&models.Variable{WorkspaceID: run.WorkspaceID, Category: "env", Key: "SYNTHETIC_PROVIDER_AUTH", Value: "mutation-only", Sensitive: true}).Error; err != nil {
		t.Fatal(err)
	}
	if rec := runnerDo(t, router, "apply-job", http.MethodGet, base+"/artifacts", nil); rec.Code != http.StatusConflict ||
		strings.Contains(rec.Body.String(), "mutation-only") {
		t.Fatalf("legacy artifact fetch during guarded apply returned status %d", rec.Code)
	}
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, base+"/artifacts", nil)
	req.Header.Set("X-Test-Key", "apply-job")
	req.Header.Set(runnercontract.MutationPreparationHeader, "1")
	assets := httptest.NewRecorder()
	router.ServeHTTP(assets, req)
	var prep runnercontract.TofuArtifacts
	if err := json.Unmarshal(assets.Body.Bytes(), &prep); err != nil {
		t.Fatal(err)
	}
	if assets.Code != http.StatusOK || prep.MutationClaim == nil || prep.MutationClaim.ReporterID != key.ID.String() ||
		prep.PlanOptions != nil || len(prep.Variables) != 0 || len(prep.EnvironmentVars) != 0 || strings.Contains(assets.Body.String(), "mutation-only") {
		t.Fatalf("guarded preparation did not return credential-free artifacts: status %d", assets.Code)
	}
	for _, name := range []string{"TFC_WORKSPACE_NAME", "TF_VAR_TFC_WORKSPACE_NAME"} {
		if got := prep.GeneratedTFCEnvironment[name]; got == "" || got != original {
			t.Errorf("guarded preparation %s = %q, want planned name %q", name, got, original)
		}
	}
	for _, name := range []string{"SYNTHETIC_PROVIDER_AUTH", "TF_VAR_TFC_PROJECT_NAME"} {
		if _, found := prep.GeneratedTFCEnvironment[name]; found {
			t.Errorf("guarded preparation included configured %s", name)
		}
	}
	if prep.TofuVersion != "1.9.2" {
		t.Errorf("guarded apply received OpenTofu %q, want the planned version 1.9.2", prep.TofuVersion)
	}
	digest := sha256.Sum256([]byte(plan))
	deadline := time.Now().UTC().Truncate(time.Microsecond).Add(15 * time.Minute)
	prepared := runnercontract.MutationPreparation{
		EphemeralVariables: names,
		OrganizationID:     key.OrganizationID.String(), PoolID: f.runnerA1.AgentPoolID.String(),
		LauncherID: f.runnerA1.ID.String(), ReporterID: key.ID.String(), WorkspaceID: run.WorkspaceID,
		RunID: run.ID, Attempt: attempt, RunType: "apply", Driver: "docker", PlacementID: "job-attempt-2",
		RuntimeIdentity: `{"boot_id":"test-boot","scope_id":"test-scope","container_id":"job-attempt-2"}`, PlanSHA256: hex.EncodeToString(digest[:]),
		State: *input, InvocationSHA256: invocation, EngineSHA256: engine, PublicationProfile: "standard",
		PublicationQualification: "test-profile-one", RecoveryReservationID: "test-volume-one",
		ExecutionDeadline: deadline, ReportDeadline: deadline.Add(time.Minute),
	}
	sign := func(proof runnercontract.MutationPreparation) runnercontract.MutationAdmissionRequest {
		t.Helper()
		wire, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		return runnercontract.MutationAdmissionRequest{
			AuthorityID: "test-authority", Preparation: wire,
			Signature: ed25519.Sign(secret, append([]byte(runnercontract.MutationPreparationDomain), wire...)),
		}
	}
	admit := func(request runnercontract.MutationAdmissionRequest, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := runnerDo(t, router, "apply-job", http.MethodPost, base+"/admit-mutation", request)
		if rec.Code != want {
			t.Fatalf("admission: status %d, want %d (%s)", rec.Code, want, rec.Body.String())
		}
		return rec
	}
	if refusal != "" {
		checkMutationAdmissionRefusal(t, f, router, run, base, prepared, sign, refusal)
		return
	}
	matching := sign(prepared)
	tampered := matching
	tampered.Preparation = []byte(strings.Replace(string(matching.Preparation), "token", "ordinary", 1))
	if string(tampered.Preparation) != string(matching.Preparation) {
		admit(tampered, http.StatusConflict)
	}
	forged := sign(prepared)
	forged.Signature[0] ^= 1
	admit(forged, http.StatusConflict)
	wrongState := prepared
	wrongState.State.Generation++
	admit(sign(wrongState), http.StatusConflict)
	wrongPlacement := prepared
	wrongPlacement.PlacementID = "another-dispatch"
	admit(sign(wrongPlacement), http.StatusConflict)
	authority.ready = func() bool { return false }
	admit(matching, http.StatusConflict)
	authority.ready = nil

	var count int64
	assertHolds := func(want int64) {
		t.Helper()
		if err := f.db.Model(&models.RunnerMutationAttempt{}).Where("run_id = ?", run.ID).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("admission holds = %d, want %d", count, want)
		}
	}
	assertHolds(0)
	first := admit(matching, http.StatusOK)
	second := admit(matching, http.StatusOK)
	if first.Body.String() != second.Body.String() {
		t.Fatal("an exact repeat must receive the original receipt")
	}
	var response runnercontract.MutationAdmissionResponse
	if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	receipt := response.Meta
	for _, name := range []string{"TFC_RUN_ID", "TF_VAR_TFC_RUN_ID", "TF_VAR_TFC_WORKSPACE_NAME"} {
		if _, present := receipt.EnvironmentVars[name]; present {
			t.Errorf("admission returned generated %s already provided at preparation", name)
		}
	}
	if got := receipt.EnvironmentVars["TF_VAR_TFC_PROJECT_NAME"]; got != "configured" {
		t.Errorf("admitted TF_VAR_TFC_PROJECT_NAME = %q, want configured value", got)
	}
	if slices.Contains(names, "token") {
		if len(receipt.Variables) != 1 || receipt.Variables["token"] != value || slices.Contains(receipt.VariablesHCL, "token") != hcl || len(receipt.VariablesHCL) > 1 {
			t.Fatalf("admission returned incorrect variables or HCL keys")
		}
	} else if len(receipt.Variables) != 0 || len(receipt.VariablesHCL) != 0 {
		t.Fatal("admission returned unrequested variables")
	}
	var held models.RunnerMutationAttempt
	if err := f.db.Take(&held, "id = ?", receipt.HoldID).Error; err != nil {
		t.Fatalf("admission answered before committing the hold: %v", err)
	}
	if receipt.EnvironmentVars["SYNTHETIC_PROVIDER_AUTH"] != "mutation-only" {
		t.Fatal("the committed admission did not provide the original worker's execution environment")
	}
	if held.ReportingCredentialID != key.ID || held.PlacementIdentity != prepared.RuntimeIdentity ||
		held.RecoveryReservationID != prepared.RecoveryReservationID || !receipt.ExecutionDeadline.Equal(deadline) {
		t.Fatalf("returned receipt does not match the persisted attempt: %+v", receipt)
	}
	wrongVolume := prepared
	wrongVolume.RecoveryReservationID = "another-volume"
	admit(sign(wrongVolume), http.StatusConflict)
	authority.ready = func() bool {
		if err := f.db.Delete(&models.APIKey{}, "id = ?", key.ID).Error; err != nil {
			t.Fatal(err)
		}
		return true
	}
	admit(matching, http.StatusForbidden)
	assertHolds(1)
}
