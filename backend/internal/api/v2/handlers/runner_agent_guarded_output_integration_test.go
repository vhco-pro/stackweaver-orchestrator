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

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestGuardedOutputRefusesExpiredOriginalReporterAndUnsignedProgress(t *testing.T) {
	f := setupAgentPrepFixture(t)
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	router, keys := f.jobDataRouterWithMutationAuthority(t, &admissionTestAuthority{key: pub})
	run := f.seedRun(t, f.runnerA1)
	now := time.Now().UTC()
	const address = `terraform_data.resource["plan-value-canary"]`
	plan := models.PlanOutput{"resource_changes": []any{
		map[string]any{"address": address, "change": map[string]any{"actions": []any{"create"}, "after": "do not report"}},
	}}
	if err := f.db.Model(run).Updates(map[string]any{
		"status": models.RunStatusApplying, "operation": models.RunOperationPlanAndApply, "plan_output": plan,
		"dispatched_at": now, "claimed_phase": "apply", "claimed_run_type": "apply", "phase_attempt": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "apply-job"); code != http.StatusOK {
		t.Fatalf("minting original reporter returned %d", code)
	}
	digest := sha256.Sum256([]byte("plan identity"))
	authority := sha256.Sum256(pub)
	hold := models.RunnerMutationAttempt{
		WorkspaceID: run.WorkspaceID, RunID: run.ID, Attempt: run.Attempt,
		OrganizationID: *f.runnerA1.OrganizationID, AgentPoolID: *f.runnerA1.AgentPoolID, LauncherID: f.runnerA1.ID,
		PlacementID: "original-container", PlacementKind: "docker", PlacementIdentity: `{"boot_id":"test-boot","scope_id":"test-scope","container_id":"original-container"}`,
		InputStateAbsent: true, PlanDigest: digest[:], PublicationProfile: "standard", ReportingCredentialID: f.keys["apply-job"].ID,
		AuthorityID: "test-authority", AdmissionKeyDigest: authority[:], PreparationSHA256: strings.Repeat("a", 64),
		AuthorizedAt: now.Add(-time.Hour), ExecutionDeadline: now.Add(time.Minute), ReportDeadline: now.Add(2 * time.Minute),
	}
	if err := f.db.Create(&hold).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Delete(&hold).Error })
	request := func(key string, req runnercontract.JobOutputRequest, status int) {
		t.Helper()
		req.RunnerID, req.Stream = f.runnerA1.ID.String(), "apply"
		reply := runnerDo(t, router, key, http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/output", req)
		if reply.Code != status || strings.Contains(reply.Body.String(), "diagnostic-canary") {
			t.Fatalf("guarded output returned %d, want %d (%s)", reply.Code, status, reply.Body.String())
		}
	}
	wire, err := json.Marshal(runnercontract.MutationProgress{
		HoldID: hold.ID.String(), RunID: run.ID, Attempt: run.Attempt,
		PreparationSHA256: hold.PreparationSHA256, Resources: []runnercontract.MutationResourceProgress{{Address: address, Action: "create", Status: "completed"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := runnercontract.JobOutputRequest{MutationProgress: &runnercontract.SignedMutationProgress{Evidence: wire}}
	request("apply-job", req, http.StatusForbidden)
	req.MutationProgress.Signature = ed25519.Sign(signer, append([]byte(runnercontract.MutationProgressDomain), wire...))
	request("a1", req, http.StatusForbidden)
	request("apply-job", req, http.StatusOK)
	var public models.RunPhaseState
	if err := f.db.Take(&public, "run_id = ? AND phase = ?", run.ID, runnercontract.MutationProgressPhase(run.Attempt)).Error; err != nil ||
		len(public.Resources) != 1 || public.Resources[0].Address != "terraform_data.resource[…]" {
		t.Fatalf("wrong verified public resource state: %+v, %v", public, err)
	}
	t.Cleanup(func() { _ = f.db.Delete(&public).Error })
	request("apply-job", runnercontract.JobOutputRequest{PrivateDiagnostics: []byte("diagnostic-canary")}, http.StatusOK)
	keyring, err := crypto.NewCryptoService(secretVarsTestKey)
	if err != nil {
		t.Fatal("constructing the diagnostic fixture keyring")
	}
	ciphertext, err := f.jobDataStore.Get(t.Context(), runnercontract.PrivateDiagnosticExcerptKey(run.ID, "apply", run.Attempt))
	if err != nil {
		t.Fatal("the private diagnostic writer did not store the object")
	}
	legacy.CheckSealed(t, keyring, string(ciphertext))

	if err := f.db.Model(&hold).Updates(map[string]any{"execution_deadline": now.Add(-time.Minute), "report_deadline": now.Add(-time.Second)}).Error; err != nil {
		t.Fatal(err)
	}
	request("apply-job", req, http.StatusForbidden)
	request("apply-job", runnercontract.JobOutputRequest{PrivateDiagnostics: []byte("diagnostic-canary")}, http.StatusForbidden)
}
