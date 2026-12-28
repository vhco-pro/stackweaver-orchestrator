// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What the host and group routes answer when a hand write meets a sync (#1165, AC-02, AC-04): a busy
// inventory 409, a duplicate name 409, a row removed while the write waited 404.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestHandWriteAnswers

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

type handWriteAnswersFixture struct {
	*ansibleAuthzFixture
	router *gin.Engine
	host   *models.AnsibleInventoryHost
}

func setupHandWriteAnswers(t *testing.T) *handWriteAnswersFixture {
	t.Helper()
	f := &handWriteAnswersFixture{ansibleAuthzFixture: setupAnsibleSubResourceAuthz(t)}
	orgRepo := repository.NewOrganizationRepository(f.db)
	svc := ansiblesvc.NewInventoryService(f.inventoryRepo, orgRepo)
	authSvc := auth.NewService(repository.NewUserRepository(f.db))
	rbacSvc := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	hosts := NewHostHandler(svc, f.inventoryRepo, authSvc, rbacSvc)
	groups := NewGroupHandler(svc, f.inventoryRepo, authSvc, rbacSvc)
	f.router = storedAsSentRouter()
	f.router.POST("/api/v2/ansible/inventories/:id/hosts", hosts.Create)
	f.router.PATCH("/api/v2/ansible/hosts/:id", hosts.Update)
	f.router.POST("/api/v2/ansible/inventories/:id/groups", groups.Create)
	f.router.PATCH("/api/v2/ansible/groups/:id", groups.Update)
	f.host = &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: uuid.MustParse(f.inventoryID), Name: "hwa-" + uuid.NewString()[:8], Hostname: "10.9.0.1", Enabled: true}
	if err := f.db.Create(f.host).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *handWriteAnswersFixture) holdSyncLock(t *testing.T) *gorm.DB {
	t.Helper()
	tx := f.db.Begin()
	t.Cleanup(func() { tx.Rollback() })
	if err := repository.LockInventorySync(tx, uuid.MustParse(f.inventoryID)); err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *handWriteAnswersFixture) patchDescription(t *testing.T, description string) (int, string) {
	t.Helper()
	code, body := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/ansible/hosts/"+f.host.ID.String(), f.owner.ID,
		`{"data":{"type":"ansible-hosts","attributes":{"description":"`+description+`"}}}`)
	return code, string(body)
}

func TestHandWriteAnswers_BusyInventoryIs409(t *testing.T) {
	t.Setenv("SERVER_WRITE_TIMEOUT", "3s") // a one second bound
	f := setupHandWriteAnswers(t)
	_ = f.holdSyncLock(t)
	code, body := f.patchDescription(t, "busy")
	if code != http.StatusConflict || !strings.Contains(body, "this inventory is busy with a sync or another change; nothing was saved, try again") {
		t.Fatalf("PATCH of a busy inventory = %d %s, want 409 busy", code, body)
	}
	// The busy answer carries the inventory-busy code, the only 409 a client retries (R-5 F-09).
	if !strings.Contains(body, `"code":"inventory-busy"`) {
		t.Errorf("busy 409 %s carries no inventory-busy code", body)
	}
	var stored models.AnsibleInventoryHost
	f.db.First(&stored, "id = ?", f.host.ID)
	if stored.Description == "busy" {
		t.Error("the refused edit was written")
	}
}

func TestHandWriteAnswers_CommitHasItsOwnTimeout(t *testing.T) {
	t.Setenv("SERVER_WRITE_TIMEOUT", "12s") // 4 seconds for the body, 6 seconds for COMMIT
	f := setupHandWriteAnswers(t)
	name := "test_slow_commit_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := f.db.Exec("CREATE FUNCTION " + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			CASE NEW.description
				WHEN 'slow commit' THEN PERFORM pg_sleep(4.3);
				WHEN 'failed commit' THEN RAISE lock_not_available;
				WHEN 'stuck commit' THEN
					PERFORM pg_sleep(8);
					RAISE EXCEPTION 'COMMIT ran past its ceiling';
			END CASE;
			RETURN NEW;
		END $$`).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Exec("DROP FUNCTION " + name + "() CASCADE").Error; err != nil {
			t.Error(err)
		}
	})
	// This trigger delays only COMMIT and only for this test's host.
	if err := f.db.Exec("CREATE CONSTRAINT TRIGGER " + name + `
		AFTER UPDATE ON ansible_inventory_hosts DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW WHEN (NEW.id = '` + f.host.ID.String() + "') EXECUTE FUNCTION " + name + "()").Error; err != nil {
		t.Fatal(err)
	}

	t.Run("commits past the lock wait bound", func(t *testing.T) {
		code, body := f.patchDescription(t, "slow commit")
		if code != http.StatusOK {
			t.Fatalf("PATCH with a slow COMMIT = %d %s, want 200", code, body)
		}
		var stored models.AnsibleInventoryHost
		if err := f.db.First(&stored, "id = ?", f.host.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.Description != "slow commit" {
			t.Errorf("stored description = %q, want %q", stored.Description, "slow commit")
		}
	})
	t.Run("commit failure is 500", func(t *testing.T) {
		code, body := f.patchDescription(t, "failed commit")
		if code != http.StatusInternalServerError || !strings.Contains(body, "SQLSTATE 55P03") {
			t.Fatalf("PATCH with a failed COMMIT = %d %s, want 500 with SQLSTATE 55P03", code, body)
		}
	})
	t.Run("commit timeout is 500", func(t *testing.T) {
		code, body := f.patchDescription(t, "stuck commit")
		if code != http.StatusInternalServerError || !strings.Contains(body, "context canceled") {
			t.Fatalf("PATCH with a stuck COMMIT = %d %s, want 500 with commit cancellation", code, body)
		}
	})
}

func TestHandWriteAnswers_DeadlineBeforeCommitIs409(t *testing.T) {
	t.Setenv("SERVER_WRITE_TIMEOUT", "12s")
	f := setupHandWriteAnswers(t)
	// Let the last statement finish successfully, then expire the body deadline before
	// handing control back to HandWrite.
	bodyFinished := false
	if err := f.db.Callback().Raw().After("gorm:raw").Register("expire_hand_write_deadline", func(tx *gorm.DB) {
		if tx.Error == nil && tx.Statement.SQL.String() == "SET LOCAL lock_timeout TO DEFAULT" {
			if _, ok := tx.Statement.Context.Deadline(); !ok {
				t.Fatal("the last hand write statement has no deadline")
			}
			<-tx.Statement.Context.Done()
			bodyFinished = true
		}
	}); err != nil {
		t.Fatal(err)
	}

	code, body := f.patchDescription(t, "past the wait deadline")
	if !bodyFinished {
		t.Fatal("the last hand write statement did not finish")
	}
	if code != http.StatusConflict || !strings.Contains(body, `"code":"inventory-busy"`) {
		t.Fatalf("PATCH whose deadline expired before COMMIT = %d %s, want 409 inventory-busy", code, body)
	}
	var stored models.AnsibleInventoryHost
	if err := f.db.First(&stored, "id = ?", f.host.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Description != f.host.Description {
		t.Errorf("stored description = %q, want %q", stored.Description, f.host.Description)
	}
}

func TestHandWriteAnswers_DuplicateNameIs409(t *testing.T) {
	f := setupHandWriteAnswers(t)
	code, body := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/hosts", f.owner.ID,
		`{"data":{"type":"ansible-hosts","attributes":{"name":"`+f.host.Name+`","hostname":"10.9.0.2"}}}`)
	if code != http.StatusConflict || !strings.Contains(string(body), `a host named \"`+f.host.Name+`\" already exists in this inventory`) {
		t.Errorf("duplicate host = %d %s, want 409", code, body)
	}
	name := "hwa-group-" + uuid.NewString()[:8]
	groupBody := `{"data":{"type":"ansible-groups","attributes":{"name":"` + name + `"}}}`
	if code, body := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/groups", f.owner.ID, groupBody); code != http.StatusCreated {
		t.Fatalf("first group = %d %s", code, body)
	}
	if code, body := storedAsSentCall(t, f.router, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventoryID+"/groups", f.owner.ID, groupBody); code != http.StatusConflict || strings.Contains(string(body), "inventory-busy") {
		t.Errorf("duplicate group = %d %s, want 409 without the busy code", code, body)
	}
	if strings.Contains(string(body), "inventory-busy") {
		t.Errorf("duplicate host 409 %s carries the busy code", body)
	}
}

// A rename onto a name the inventory already has answers 409 without the busy code, for hosts and
// groups (#1165, AC-04, R-5 F-10).
func TestHandWriteAnswers_DuplicateRenameIs409(t *testing.T) {
	f := setupHandWriteAnswers(t)
	other := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.host.InventoryID, Name: "hwa-other-" + uuid.NewString()[:8], Hostname: "10.9.0.3", Enabled: true}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	code, body := storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/ansible/hosts/"+other.ID.String(), f.owner.ID,
		`{"data":{"type":"ansible-hosts","attributes":{"name":"`+f.host.Name+`"}}}`)
	if code != http.StatusConflict || !strings.Contains(string(body), "already exists in this inventory") || strings.Contains(string(body), "inventory-busy") {
		t.Errorf("host rename onto a taken name = %d %s, want 409 duplicate without the busy code", code, body)
	}
	groups := [2]*models.AnsibleInventoryGroup{}
	for i := range groups {
		groups[i] = &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: f.host.InventoryID, Name: "hwa-g-" + uuid.NewString()[:8]}
		if err := f.db.Create(groups[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	code, body = storedAsSentCall(t, f.router, http.MethodPatch, "/api/v2/ansible/groups/"+groups[1].ID.String(), f.owner.ID,
		`{"data":{"type":"ansible-groups","attributes":{"name":"`+groups[0].Name+`"}}}`)
	if code != http.StatusConflict || !strings.Contains(string(body), "already exists in this inventory") || strings.Contains(string(body), "inventory-busy") {
		t.Errorf("group rename onto a taken name = %d %s, want 409 duplicate without the busy code", code, body)
	}
}

func TestHandWriteAnswers_RowRemovedWhileWaitingIs404(t *testing.T) {
	f := setupHandWriteAnswers(t)
	apply := f.holdSyncLock(t)
	type result struct {
		code int
		body string
	}
	done := make(chan result, 1)
	go func() {
		code, body := f.patchDescription(t, "late")
		done <- result{code, body}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n int64
		f.db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%pg_advisory_xact_lock%'`).Scan(&n)
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the PATCH never waited on the sync lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := apply.Exec("DELETE FROM ansible_inventory_hosts WHERE id = ?", f.host.ID).Error; err != nil {
		t.Fatal(err)
	}
	apply.Commit()
	r := <-done
	if r.code != http.StatusNotFound {
		t.Fatalf("PATCH of a host pruned while it waited = %d %s, want 404", r.code, r.body)
	}
	var n int64
	f.db.Model(&models.AnsibleInventoryHost{}).Where("id = ?", f.host.ID).Count(&n)
	if n != 0 {
		t.Error("the PATCH brought the host back")
	}
}

// A PATCH answers with the host as stored after the write: its groups and its new updated-at
// (#1165, R-4 F-05).
func TestHandWriteAnswers_PatchAnswersTheStoredHost(t *testing.T) {
	f := setupHandWriteAnswers(t)
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: f.host.InventoryID, Name: "hwa-g-" + uuid.NewString()[:8]}
	if err := f.db.Create(group).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Exec("DELETE FROM ansible_inventory_groups WHERE id = ?", group.ID) })
	if err := f.db.Exec("INSERT INTO ansible_inventory_host_groups (ansible_inventory_host_id, ansible_inventory_group_id) VALUES (?, ?)", f.host.ID, group.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM ansible_inventory_host_groups WHERE ansible_inventory_host_id = ?", f.host.ID)
	})
	if err := f.db.Exec("UPDATE ansible_inventory_hosts SET updated_at = now() - interval '1 day' WHERE id = ?", f.host.ID).Error; err != nil {
		t.Fatal(err)
	}
	code, body := f.patchDescription(t, "fresh")
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d %s", code, body)
	}
	var doc struct {
		Data struct {
			Attributes struct {
				UpdatedAt string `json:"updated-at"`
			} `json:"attributes"`
			Relationships struct {
				Groups struct {
					Data []struct{ ID string } `json:"data"`
				} `json:"groups"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Data.Relationships.Groups.Data) != 1 || doc.Data.Relationships.Groups.Data[0].ID != group.ID.String() {
		t.Errorf("the answer lists groups %v, want the host's group", doc.Data.Relationships.Groups.Data)
	}
	updated, err := time.Parse(time.RFC3339, doc.Data.Attributes.UpdatedAt)
	if err != nil || time.Since(updated) > time.Hour {
		t.Errorf("the answer's updated-at %q is not the write's", doc.Data.Attributes.UpdatedAt)
	}
}
