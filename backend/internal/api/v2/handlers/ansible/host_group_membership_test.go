// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Host group membership on a static inventory (#346). A host joins and leaves a group through
// POST and DELETE /ansible/hosts/:id/groups/:group_id, and the host's groups relationship shows
// the result. Membership is not a host attribute: a host create or update that carries group_ids
// (either spelling) is refused with a 400 naming the membership route and changes nothing. The
// defect this was written against: the frontend client declared group_ids on host writes and the
// handler bound only the other attributes, so the groups were dropped with a 200.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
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

func TestHostGroupMembership(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	inventoryID := uuid.MustParse(f.inventoryID)
	orgRepo := repository.NewOrganizationRepository(db)
	inventoryService := ansiblesvc.NewInventoryService(f.inventoryRepo, orgRepo)
	h := NewHostHandler(inventoryService, f.inventoryRepo,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db)))
	router := storedAsSentRouter()
	router.POST("/api/v2/ansible/inventories/:id/hosts", h.Create)
	router.GET("/api/v2/ansible/hosts/:id", h.Get)
	router.PATCH("/api/v2/ansible/hosts/:id", h.Update)
	router.POST("/api/v2/ansible/hosts/:id/groups/:group_id", h.AddToGroup)
	router.DELETE("/api/v2/ansible/hosts/:id/groups/:group_id", h.RemoveFromGroup)

	sfx := uuid.NewString()[:8]
	host, err := inventoryService.CreateHost(t.Context(), inventoryID, "member-"+sfx, "", "10.87.2.1", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	group, err := inventoryService.CreateGroup(t.Context(), inventoryID, "web-"+sfx, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Runs before the fixture's cleanup, which removes only its own hosts' join rows.
	t.Cleanup(func() {
		db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id = ?", host.ID)
	})
	hostPath := "/api/v2/ansible/hosts/" + host.ID.String()
	membershipPath := hostPath + "/groups/" + group.ID.String()

	groupsOf := func(t *testing.T) []string {
		t.Helper()
		code, body := storedAsSentCall(t, router, http.MethodGet, hostPath, f.owner.ID, "")
		if code != http.StatusOK {
			t.Fatalf("read host = %d (%s)", code, body)
		}
		var doc struct {
			Data struct {
				Attributes    map[string]any `json:"attributes"`
				Relationships struct {
					Groups struct {
						Data []struct {
							ID string `json:"id"`
						} `json:"data"`
					} `json:"groups"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, g := range doc.Data.Relationships.Groups.Data {
			ids = append(ids, g.ID)
		}
		return ids
	}
	wantRefused := func(t *testing.T, key string, code int, body []byte) {
		t.Helper()
		if code != http.StatusBadRequest || !strings.Contains(string(body), "/groups/:group_id") {
			t.Fatalf("write = %d %s, want 400 naming the membership route", code, body)
		}
		if !strings.Contains(string(body), `"pointer":"/data/attributes/`+key+`"`) {
			t.Errorf("refusal = %s, want its source at %s", body, key)
		}
	}

	for _, key := range []string{"group_ids", "group-ids"} {
		t.Run("an update carrying "+key+" is refused and changes nothing", func(t *testing.T) {
			body := fmt.Sprintf(`{"data":{"type":"ansible-hosts","attributes":{"name":"renamed-%s","%s":[%q]}}}`, sfx, key, group.ID)
			code, resp := storedAsSentCall(t, router, http.MethodPatch, hostPath, f.owner.ID, body)
			wantRefused(t, key, code, resp)
			if got := groupsOf(t); len(got) != 0 {
				t.Errorf("host groups = %v after a refused update, want none", got)
			}
			var stored models.AnsibleInventoryHost
			if err := db.First(&stored, "id = ?", host.ID).Error; err != nil || stored.Name != host.Name {
				t.Errorf("a refused update renamed the host to %q (%v)", stored.Name, err)
			}
		})
		t.Run("a create carrying "+key+" is refused and stores no host", func(t *testing.T) {
			name := "refused-" + key + "-" + sfx
			body := fmt.Sprintf(`{"data":{"type":"ansible-hosts","attributes":{"name":%q,"%s":[%q]}}}`, name, key, group.ID)
			code, resp := storedAsSentCall(t, router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/hosts", f.owner.ID, body)
			wantRefused(t, key, code, resp)
			var n int64
			if err := db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ? AND name = ?", inventoryID, name).Count(&n).Error; err != nil || n != 0 {
				t.Errorf("a refused create stored %d host(s) (%v)", n, err)
			}
		})
	}

	t.Run("the membership route adds and removes the host", func(t *testing.T) {
		if code, body := storedAsSentCall(t, router, http.MethodPost, membershipPath, f.owner.ID, ""); code != http.StatusNoContent {
			t.Fatalf("add = %d (%s), want 204", code, body)
		}
		if got := groupsOf(t); len(got) != 1 || got[0] != group.ID.String() {
			t.Fatalf("host groups = %v after adding, want [%s]", got, group.ID)
		}
		if code, body := storedAsSentCall(t, router, http.MethodDelete, membershipPath, f.owner.ID, ""); code != http.StatusNoContent {
			t.Fatalf("remove = %d (%s), want 204", code, body)
		}
		if got := groupsOf(t); len(got) != 0 {
			t.Fatalf("host groups = %v after removing, want none", got)
		}
	})
}
