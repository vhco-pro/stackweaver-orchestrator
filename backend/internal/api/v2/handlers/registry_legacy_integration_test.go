// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

func TestRegistryPrivatePlanWriterUsesEnvelope(t *testing.T) {
	value := legacy.Values(t)["private plan JSON"]
	keyring := legacy.Keyring(t)
	store := storagetest.NewMemory()
	handler := &RunnerAgentHandler{storageClient: store, cryptoService: keyring}
	run := &models.Run{ID: "run-fixture"}
	if err := handler.capturePrivatePlan(t.Context(), run, value.Plaintext); err != nil {
		t.Fatal("the private plan writer rejected the fixture")
	}
	ciphertext, err := store.Get(t.Context(), models.RunPrivatePlanJSONKey(run.ID, run.PlanJSONDigest))
	if err != nil {
		t.Fatal("the private plan writer did not store the object")
	}
	legacy.CheckSealed(t, keyring, string(ciphertext))
}

func TestRegistryLegacyGitCredential(t *testing.T) {
	value := legacy.Values(t)["git_credentials.encrypted_secret"]
	keyring := legacy.Keyring(t)
	f := setupGitCredFixtureWithCipher(t, nil, keyring)
	credential := f.createAs(t, f.owner.ID, httpsBody("registry-fixture"))
	legacy.CheckSealed(t, keyring, credential.EncryptedSecret)

	response := authzRequest(t, f.router, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/ssh-keys", f.owner.ID, map[string]any{
		"data": map[string]any{"type": "ssh-keys", "attributes": map[string]string{
			"name": "registry-ssh", "value": newTestPrivateKey(t, ""),
		}},
	})
	if response.Code != http.StatusCreated {
		t.Fatalf("the SSH key writer refused the fixture, status %d", response.Code)
	}
	var sshCredential models.GitCredential
	if err := f.db.Take(&sshCredential, "organization_id = ? AND name = ?", f.orgA.ID, "registry-ssh").Error; err != nil {
		t.Fatal("reading the SSH key fixture")
	}
	legacy.CheckSealed(t, keyring, sshCredential.EncryptedSecret)

	if err := f.db.Model(credential).Update("encrypted_secret", value.Ciphertext).Error; err != nil {
		t.Fatal("storing the legacy Git credential")
	}
	row, err := repository.NewGitCredentialRepository(f.db).GetByID(t.Context(), credential.ID)
	if err != nil {
		t.Fatal("reading the legacy Git credential")
	}
	h := &RunnerAgentHandler{variableService: variable.NewServiceWithKeyring(nil, nil, nil, nil, keyring)}
	plain, err := h.decryptGitSecret(row)
	if err != nil || plain != value.Plaintext {
		t.Fatal("the runner did not open the legacy Git credential")
	}
}
