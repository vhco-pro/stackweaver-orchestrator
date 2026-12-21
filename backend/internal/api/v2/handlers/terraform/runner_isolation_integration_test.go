// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type testIsolationAuthority func(uuid.UUID, uuid.UUID, string, string) ed25519.PublicKey

func (a testIsolationAuthority) Key(_ context.Context, org, pool uuid.UUID, driver, authority string) ed25519.PublicKey {
	return a(org, pool, driver, authority)
}

func TestStateVersionContract_IndependentIsolationAfterRegistrationLoss(t *testing.T) {
	f := setupStateVersionContract(t)
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldPub, oldSecret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.seedRecoveryHold(t)
	var hold models.RunnerMutationAttempt
	if err := f.db.Take(&hold, "workspace_id = ?", f.workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	admissionKey := sha256.Sum256(oldPub)
	hold.PlacementKind, hold.PlacementID = "kubernetes", "same-pod-name"
	hold.PlacementIdentity = `{"boot_id":"old-boot","scope_id":"old-cgroup","pod_uid":"old-pod-uid","node_id":"original-node"}`
	hold.AdmissionKeyDigest = admissionKey[:]
	if err := f.db.Save(&hold).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.RunnerMutationIsolation{}, "hold_id = ?", hold.ID) })

	orgs := repository.NewOrganizationRepository(f.db)
	teams := repository.NewTeamRepository(f.db)
	projects := repository.NewProjectRepository(f.db)
	h := &WorkspaceHandlerV2{
		db: f.db, workspaceRepo: repository.NewWorkspaceRepository(f.db),
		authService: auth.NewService(repository.NewUserRepository(f.db)), rbacService: rbac.NewServiceWithTeams(orgs, teams, projects),
		runRepo: repository.NewRunRepository(f.db),
	}
	h.SetRunnerIsolationAuthority(testIsolationAuthority(func(org, pool uuid.UUID, driver, authority string) ed25519.PublicKey {
		if org != hold.OrganizationID || pool != hold.AgentPoolID || driver != hold.PlacementKind {
			return nil
		}
		switch authority {
		case "node-runtime-authority":
			return pub
		case "launcher-key-alias":
			return oldPub
		}
		return nil
	}))
	f.router.POST("/workspaces/:id/actions/verify-runner-isolation", h.VerifyRunnerIsolation)
	if err := f.db.Where("user_id = ?", f.other.ID).Delete(&models.TeamMember{}).Error; err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	proof := runnercontract.MutationIsolationEvidence{
		MutationPlacement: runnercontract.MutationPlacement{
			Attempt: hold.Attempt, Driver: hold.PlacementKind, PlacementID: hold.PlacementID, RuntimeIdentity: hold.PlacementIdentity,
		},
		EvidenceID: "node-runtime-record", HoldID: hold.ID.String(), WorkspaceID: hold.WorkspaceID,
		OrganizationID: hold.OrganizationID.String(), PoolID: hold.AgentPoolID.String(), LauncherID: hold.LauncherID.String(),
		RunID: hold.RunID, Observation: runnercontract.IsolationPodStopped, ObservedAt: observed,
	}
	sign := func(evidence runnercontract.MutationIsolationEvidence, authority string, signer ed25519.PrivateKey) string {
		t.Helper()
		wire, err := json.Marshal(evidence)
		if err != nil {
			t.Fatal(err)
		}
		request := runnercontract.MutationIsolationRequest{
			AuthorityID: authority, Evidence: wire,
			Signature: ed25519.Sign(signer, append([]byte(runnercontract.MutationIsolationDomain), wire...)),
		}
		body, err := json.Marshal(map[string]any{"data": map[string]any{"type": "runner-isolation-verifications", "attributes": request}})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	path := "/workspaces/" + f.workspace.ID + "/actions/verify-runner-isolation"
	post := func(user uuid.UUID, request string, want int) string {
		t.Helper()
		code, body := f.call(t, user, http.MethodPost, path, request)
		if code != want {
			t.Fatalf("record isolation: status %d, want %d (%s)", code, want, body)
		}
		return string(body)
	}
	signed := sign(proof, "node-runtime-authority", secret)
	post(f.other.ID, signed, http.StatusForbidden)
	post(f.owner.ID, sign(proof, "launcher-key-alias", oldSecret), http.StatusConflict)
	post(f.owner.ID, sign(proof, "untrusted-runtime-authority", secret), http.StatusConflict)
	lost := proof
	lost.Observation = "node-unreachable"
	post(f.owner.ID, sign(lost, "node-runtime-authority", secret), http.StatusConflict)
	replaced := proof
	replaced.RuntimeIdentity = strings.ReplaceAll(replaced.RuntimeIdentity, "old-pod-uid", "replacement-pod-uid")
	post(f.owner.ID, sign(replaced, "node-runtime-authority", secret), http.StatusConflict)
	if status := post(f.owner.ID, signed, http.StatusOK); !strings.Contains(status, runnercontract.MutationPlacementIsolated) {
		t.Fatalf("placement was not isolated: %s", status)
	}
	post(f.owner.ID, signed, http.StatusOK)
	var isolated models.RunnerMutationIsolation
	if err := f.db.Take(&isolated, "hold_id = ?", hold.ID).Error; err != nil || !isolated.Independent || isolated.EvidenceID != proof.EvidenceID {
		t.Fatalf("missing durable exact isolation decision: %v", err)
	}
	discovery := "/workspaces/" + f.workspace.ID + "/current-state-version"
	if code, raw := f.call(t, f.owner.ID, http.MethodGet, discovery, ""); code != http.StatusConflict ||
		!strings.Contains(string(raw), "state_recovery_pending") {
		t.Fatalf("placement-only settlement released the held state: %d (%s)", code, raw)
	}
}
