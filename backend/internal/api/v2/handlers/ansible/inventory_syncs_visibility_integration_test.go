// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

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
)

func TestInventorySyncHistory_ProjectReader(t *testing.T) {
	f := setupCredentialUse(t)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "read"})
	orgs := repository.NewOrganizationRepository(f.db)
	handler := NewInventorySyncHandler(
		repository.NewAnsibleInventorySyncRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)),
	)
	router := storedAsSentRouter()
	router.GET("/api/v2/ansible/inventories/:id/syncs", handler.List)
	router.GET("/api/v2/ansible/inventory-syncs/:sync_id", handler.Get)

	attempt := models.AnsibleInventorySync{
		ID: uuid.New(), InventoryID: f.ownInventory, Status: models.InventorySyncStatusSuccessful,
		Output: "Discovered 3 hosts in 1 groups",
	}
	if err := f.db.Create(&attempt).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&models.AnsibleInventorySync{}, "id = ?", attempt.ID).Error; err != nil {
			t.Error(err)
		}
	})
	endpoints := []struct {
		name, path, want string
	}{
		{"list", "/api/v2/ansible/inventories/" + f.ownInventory.String() + "/syncs", attempt.ID.String()},
		{"detail", "/api/v2/ansible/inventory-syncs/" + attempt.ID.String(), attempt.Output},
	}
	for _, tc := range endpoints {
		t.Run(tc.name, func(t *testing.T) {
			code, body := storedAsSentCall(t, router, http.MethodGet, tc.path, f.member, "")
			if code != http.StatusForbidden || strings.Contains(string(body), tc.want) {
				t.Errorf("sync history for a project reader = %d, want 403 without the history", code)
			}
		})
	}
	f.grant(t, nil, map[uuid.UUID]string{f.sibling: "read"})
	for _, tc := range endpoints {
		t.Run(tc.name+" of another project", func(t *testing.T) {
			code, body := storedAsSentCall(t, router, http.MethodGet, tc.path, f.member, "")
			if code != http.StatusForbidden || strings.Contains(string(body), tc.want) {
				t.Errorf("sync history for a reader of another project = %d, want 403 without the history", code)
			}
		})
	}
}
