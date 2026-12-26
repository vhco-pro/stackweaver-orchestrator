// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The INI download of an inventory answers a name the file cannot hold with an error that names it and
// points to JSON, where the JSON download holds it.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryINI

//go:build integration

package ansible

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestInventoryINI_RefusesANameItCannotHold(t *testing.T) {
	f := setupCredentialUse(t)
	repo := repository.NewAnsibleInventoryRepository(f.db)
	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	handler := NewInventoryHandler(ansiblesvc.NewInventoryService(repo, orgs), repo, orgs, projects,
		auth.NewService(repository.NewUserRepository(f.db)), rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects),
		nil, nil, repository.NewVCSConnectionRepository(f.db))
	router := storedAsSentRouter()
	router.GET("/api/v2/ansible/inventories/:id/ini", handler.GetInventoryINI)
	router.GET("/api/v2/ansible/inventories/:id/json", handler.GetInventoryJSON)
	f.grant(t, &models.TeamOrganizationAccess{ReadAnsibleInventories: true}, nil)

	inventory := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org, Name: "ini-" + uuid.NewString()[:8], Type: models.InventoryTypeStatic,
		Variables: models.InventoryVariables{"region": "eu"},
	}
	if err := f.db.Create(inventory).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Delete(&models.AnsibleInventoryGroup{}, "inventory_id = ?", inventory.ID)
		f.db.Delete(&models.AnsibleInventory{}, "id = ?", inventory.ID)
	})
	path := "/api/v2/ansible/inventories/" + inventory.ID.String()

	code, body := storedAsSentCall(t, router, http.MethodGet, path+"/ini", f.member, "")
	assertStatus(t, "the INI of plain names", code, body, http.StatusOK)

	if err := f.db.Create(&models.AnsibleInventoryGroup{InventoryID: inventory.ID, Name: "tag:web"}).Error; err != nil {
		t.Fatal(err)
	}
	code, body = storedAsSentCall(t, router, http.MethodGet, path+"/ini", f.member, "")
	assertStatus(t, "the INI", code, body, http.StatusUnprocessableEntity)
	if !strings.Contains(string(body), "tag:web") || !strings.Contains(string(body), "JSON") {
		t.Errorf("the refusal is %s, want it to name the group and point to JSON", body)
	}
	code, body = storedAsSentCall(t, router, http.MethodGet, path+"/json", f.member, "")
	assertStatus(t, "the JSON", code, body, http.StatusOK)
}
