// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An inventory's read says whether it can be the target of an inventory_sync schedule, by the same
// rule schedule create uses (#1333): a client can tell before it creates, and the read and the
// create never disagree.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestInventorySyncSchedulable'

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestInventorySyncSchedulable(t *testing.T) {
	f := setupRequestContract(t)
	db := f.db
	var org models.Organization
	if err := db.First(&org, "name = ?", f.orgName).Error; err != nil {
		t.Fatal(err)
	}
	connection := uuid.MustParse(f.connectionID)
	sfx := uuid.NewString()[:6]
	vcs := func(name string, conn *uuid.UUID, applied int64) *models.AnsibleInventory {
		return &models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: org.ID, Name: name + "-" + sfx, Type: models.InventoryTypeVCS,
			VCSConnectionID: conn, VCSRepository: "owner/repo", InventoryPath: "hosts.yml",
			LastSyncSequence: applied, AppliedSyncSequence: applied,
		}
	}
	cases := []struct {
		inv  *models.AnsibleInventory
		want bool
	}{
		{&models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "static-" + sfx, Type: models.InventoryTypeStatic}, false},
		{vcs("never-synced", &connection, 0), false},
		{vcs("applied", &connection, 1), true},
		{vcs("no-connection", nil, 1), false},
	}
	// Another organization's otherwise schedulable inventory.
	otherOrg := &models.Organization{ID: uuid.New(), Name: "schedulable-other-" + sfx}
	otherConn := &models.VCSConnection{ID: uuid.New(), OrganizationID: otherOrg.ID, Provider: models.VCSProviderGitHub, AccountName: "other-" + sfx, AccountType: "organization", InstallationID: "2"}
	foreign := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: otherOrg.ID, Name: "foreign-" + sfx, Type: models.InventoryTypeVCS,
		VCSConnectionID: &otherConn.ID, VCSRepository: "owner/repo", InventoryPath: "hosts.yml", LastSyncSequence: 1, AppliedSyncSequence: 1,
	}
	rows := []any{otherOrg, otherConn, foreign}
	for _, c := range cases {
		rows = append(rows, c.inv)
	}
	for _, row := range rows {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	ids := []uuid.UUID{foreign.ID}
	for _, c := range cases {
		ids = append(ids, c.inv.ID)
	}
	t.Cleanup(func() {
		db.Where("inventory_id IN ?", ids).Delete(&models.AnsibleSchedule{})
		db.Where("id IN ?", ids).Delete(&models.AnsibleInventory{})
		db.Where("id = ?", otherConn.ID).Delete(&models.VCSConnection{})
		db.Where("id = ?", otherOrg.ID).Delete(&models.Organization{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	inventoryRepo := repository.NewAnsibleInventoryRepository(db)
	handler := NewInventoryHandler(
		ansiblesvc.NewInventoryService(inventoryRepo, orgRepo), inventoryRepo, orgRepo, projectRepo,
		auth.NewService(repository.NewUserRepository(db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo),
		nil, nil, repository.NewVCSConnectionRepository(db),
	)
	router := storedAsSentRouter()
	router.GET("/ansible/inventories/:id", handler.Get)
	router.GET("/organizations/:name/ansible/inventories", handler.List)
	get := func(path string) (int, []byte) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, strings.NewReader(""))
		r.Header.Set("X-Test-User", f.owner.String())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r)
		return rec.Code, rec.Body.Bytes()
	}

	code, body := get("/organizations/" + f.orgName + "/ansible/inventories?page[size]=100")
	if code != http.StatusOK {
		t.Fatalf("list = %d (%s)", code, body)
	}
	var list struct {
		Data []storedAsSentResource `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	listed := map[string]map[string]any{}
	for _, d := range list.Data {
		listed[d.ID] = d.Attributes
	}

	for _, c := range cases {
		t.Run(c.inv.Name, func(t *testing.T) {
			code, body := get("/ansible/inventories/" + c.inv.ID.String())
			if code != http.StatusOK {
				t.Fatalf("get = %d (%s)", code, body)
			}
			var doc struct {
				Data storedAsSentResource `json:"data"`
			}
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			assertStoredBool(t, "read", doc.Data.Attributes, "sync-schedulable", c.want)
			attrs, ok := listed[c.inv.ID.String()]
			if !ok {
				t.Fatalf("the list does not carry the inventory")
			}
			assertStoredBool(t, "list", attrs, "sync-schedulable", c.want)

			code, _, body = f.call(t, http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules",
				`{"data":{"type":"schedules","attributes":{"name":"schedulable-`+uuid.NewString()[:6]+`","schedule-type":"inventory_sync","inventory-id":"`+c.inv.ID.String()+`","cron-expression":"0 2 * * *","timezone":"UTC"}}}`)
			if accepted := code == http.StatusCreated; accepted != c.want {
				t.Errorf("schedule create = %d (%s), want accepted %v as sync-schedulable says", code, body, c.want)
			}
		})
	}

	code, _, body = f.call(t, http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules",
		`{"data":{"type":"schedules","attributes":{"name":"schedulable-foreign","schedule-type":"inventory_sync","inventory-id":"`+foreign.ID.String()+`","cron-expression":"0 2 * * *","timezone":"UTC"}}}`)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "inventory not found") {
		t.Errorf("schedule create for another organization's inventory = %d (%s), want 400 inventory not found", code, body)
	}
}
