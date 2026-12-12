// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The create and update responses of a credential say which secrets it holds after the write.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialWrite_ReportsStoredSecrets

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

type secretFlags struct {
	Password       bool `json:"has-password"`
	VaultPassword  bool `json:"has-vault-password"`
	BecomePassword bool `json:"has-become-password"`
	SSHPrivateKey  bool `json:"has-ssh-private-key"`
}

func responseFlags(t *testing.T, body []byte) (string, secretFlags) {
	t.Helper()
	var doc struct {
		Data struct {
			ID         string      `json:"id"`
			Attributes secretFlags `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the response %s: %v", body, err)
	}
	return doc.Data.ID, doc.Data.Attributes
}

func TestCredentialWrite_ReportsStoredSecrets(t *testing.T) {
	f := setupNeighbourScope(t)
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewCredentialHandler(ansiblesvc.NewCredentialService(repository.NewAnsibleCredentialRepository(f.db), []byte("0123456789abcdef0123456789abcdef")),
		orgRepo, projectRepo, auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router.POST("/api/v2/organizations/:name/ansible/credentials", h.Create)
	f.router.PATCH("/api/v2/ansible/credentials/:id", h.Update)

	code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/credentials", neighbourDocument(t, "ansible-credentials", map[string]any{
		"name": "secretflags-" + uuid.NewString()[:8], "credential-type": "ssh", "username": "deploy", "password": "stored",
	}, map[string]string{"project": f.project}, nil))
	if code != http.StatusCreated {
		t.Fatalf("creating a credential = %d, want 201 (%s)", code, body)
	}
	id, got := responseFlags(t, body)
	t.Cleanup(func() { f.db.Where("id = ?", id).Delete(&models.AnsibleCredential{}) })
	if want := (secretFlags{Password: true}); got != want {
		t.Errorf("the create response reports %+v, want %+v", got, want)
	}

	code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/credentials/"+id, neighbourDocument(t, "ansible-credentials", map[string]any{
		"vault-password": "added",
	}, nil, nil))
	if code != http.StatusOK {
		t.Fatalf("updating the credential = %d, want 200 (%s)", code, body)
	}
	if _, got := responseFlags(t, body); got != (secretFlags{Password: true, VaultPassword: true}) {
		t.Errorf("the update response reports %+v, want the password and the added vault password", got)
	}
}
