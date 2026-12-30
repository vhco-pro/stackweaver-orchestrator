// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestRunnerMutationRecovery_OriginalLauncherReattachesAndRecordsIsolation(t *testing.T) {
	f := setupAgentPrepFixture(t)
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	router, keys := f.jobDataRouterWithMutationAuthority(t, &admissionTestAuthority{key: pub})
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "apply-job"); code != http.StatusOK {
		t.Fatalf("minting job token returned %d", code)
	}
	key := f.keys["apply-job"]
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := runnercontract.MutationPlacement{
		Attempt: run.Attempt, Driver: "docker", PlacementID: "original-container",
		RuntimeIdentity: `{"boot_id":"boot-a","scope_id":"scope-a","container_id":"original-container"}`,
	}
	plan := sha256.Sum256([]byte("exact plan"))
	authorityDigest := sha256.Sum256(pub)
	hold := &models.RunnerMutationAttempt{
		WorkspaceID: run.WorkspaceID, RunID: run.ID, Attempt: run.Attempt,
		OrganizationID: *f.runnerA1.OrganizationID, AgentPoolID: *f.runnerA1.AgentPoolID, LauncherID: f.runnerA1.ID,
		PlacementID: binding.PlacementID, PlacementKind: binding.Driver, PlacementIdentity: binding.RuntimeIdentity,
		InputStateAbsent: true, PlanDigest: plan[:], PublicationProfile: "standard",
		ReportingCredentialID: key.ID, AuthorityID: "test-authority", AdmissionKeyDigest: authorityDigest[:],
		AuthorizedAt: now.Add(-time.Hour), ExecutionDeadline: now.Add(15 * time.Minute), ReportDeadline: now.Add(time.Hour),
	}
	if err := f.db.Create(hold).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Delete(&models.RunnerMutationIsolation{}, "hold_id = ?", hold.ID)
		f.db.Delete(hold)
	})
	base := "/api/v2/runner/jobs/" + run.ID
	expect := func(token, action string, body any, code int) string {
		t.Helper()
		rec := runnerDo(t, router, token, http.MethodPost, base+action, body)
		if rec.Code != code {
			t.Fatalf("%s %s returned %d, want %d (%s)", token, action, rec.Code, code, rec.Body.String())
		}
		return rec.Body.String()
	}
	expect("apply-job", "/reattach", binding, http.StatusForbidden)
	expect("a2", "/reattach", binding, http.StatusForbidden)
	expect("b1", "/reattach", binding, http.StatusForbidden)
	other := binding
	other.RuntimeIdentity = strings.ReplaceAll(other.RuntimeIdentity, "boot-a", "boot-b")
	expect("a1", "/reattach", other, http.StatusConflict)
	status := expect("a1", "/reattach", binding, http.StatusOK)
	var reattached runnercontract.MutationRecoveryResponse
	if err := json.Unmarshal([]byte(status), &reattached); err != nil || reattached.Meta.HoldID != hold.ID.String() ||
		reattached.Meta.Disposition != runnercontract.MutationAwaitingReport || !reattached.Meta.ExecutionDeadline.Equal(hold.ExecutionDeadline) ||
		!reattached.Meta.ReportDeadline.Equal(hold.ReportDeadline) || strings.Contains(status, "token") {
		t.Fatalf("reattach leaked authority or changed the original attempt: %v (%s)", err, status)
	}
	expiredExecution, expiredReport := now.Add(-time.Minute), now.Add(-time.Second)
	if err := f.db.Model(hold).Updates(map[string]any{"execution_deadline": expiredExecution, "report_deadline": expiredReport}).Error; err != nil {
		t.Fatal(err)
	}
	if expired := expect("a1", "/reattach", binding, http.StatusOK); !strings.Contains(expired, runnercontract.MutationReportExpired) {
		t.Fatalf("original deadline was extended: %s", expired)
	}
	proof := runnercontract.MutationIsolationEvidence{
		MutationPlacement: binding, EvidenceID: "test-scope-confirmed-empty", HoldID: hold.ID.String(),
		WorkspaceID: hold.WorkspaceID, OrganizationID: hold.OrganizationID.String(), PoolID: hold.AgentPoolID.String(),
		LauncherID: hold.LauncherID.String(), RunID: hold.RunID, Observation: runnercontract.IsolationContainerStopped, ObservedAt: now,
	}
	sign := func(evidence runnercontract.MutationIsolationEvidence) runnercontract.MutationIsolationRequest {
		t.Helper()
		raw, err := json.Marshal(evidence)
		if err != nil {
			t.Fatal(err)
		}
		return runnercontract.MutationIsolationRequest{
			AuthorityID: hold.AuthorityID, Evidence: raw,
			Signature: ed25519.Sign(secret, append([]byte(runnercontract.MutationIsolationDomain), raw...)),
		}
	}
	forged := sign(proof)
	forged.Signature[0] ^= 1
	expect("a1", "/settle-failure", forged, http.StatusConflict)
	replaced := proof
	replaced.MutationPlacement = other
	expect("a1", "/settle-failure", sign(replaced), http.StatusConflict)
	expect("apply-job", "/settle-failure", sign(proof), http.StatusForbidden)
	body := expect("a1", "/settle-failure", sign(proof), http.StatusOK)
	if replay := expect("a1", "/settle-failure", sign(proof), http.StatusOK); body != replay {
		t.Fatal("an exact failure replay changed the recorded disposition")
	}
	var persisted models.RunnerMutationAttempt
	if err := f.db.Take(&persisted, "id = ?", hold.ID).Error; err != nil || persisted.SettledAt != nil {
		t.Fatalf("runtime settlement reopened workspace: %v, %v", persisted.SettledAt, err)
	}
	var current models.Run
	if err := f.db.Take(&current, "id = ?", run.ID).Error; err != nil || current.Status != models.RunStatusErrored {
		t.Fatalf("runtime settlement did not record a failed run: %s, %v", current.Status, err)
	}
}

func TestRunnerMutationRecovery_ClassifiesSupersededAttemptWithoutHold(t *testing.T) {
	f := setupAgentPrepFixture(t)
	router, _ := f.jobDataRouterWithMutationAuthority(t, nil)
	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(run).Updates(map[string]any{
		"status": models.RunStatusApplying, "attempt": 2, "phase_attempt": 2,
		"dispatched_at": time.Now(), "claimed_phase": "apply", "claimed_run_type": "apply",
	}).Error; err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/runner/jobs/" + run.ID + "/reattach"
	for _, tc := range []struct {
		key     string
		attempt int
		status  int
		code    string
	}{
		{"a1", 1, http.StatusConflict, runnercontract.ErrorCodeJobClaimStale},
		{"a1", 2, http.StatusNotFound, runnercontract.ErrorCodeNoGuardedMutation},
		{"a1", 3, http.StatusConflict, runnercontract.ErrorCodeMutationRecovery},
		{"a2", 1, http.StatusForbidden, ""},
		{"b1", 1, http.StatusForbidden, ""},
	} {
		rec := runnerDo(t, router, tc.key, http.MethodPost, path, runnercontract.MutationPlacement{Attempt: tc.attempt})
		if code := errorCode(t, rec.Body.Bytes()); rec.Code != tc.status || code != tc.code {
			t.Errorf("%s reattaching attempt %d = %d %q, want %d %q", tc.key, tc.attempt, rec.Code, code, tc.status, tc.code)
		}
	}
}
