// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for
// details.

// Inventory sync schedules through the API (#1112, AC-06 and AC-07): create and enable answer 400
// with the Design sentences for every target that is not an applied VCS inventory of the
// organization, PATCH refuses the type and target, the list's meta names the schedule types, and
// Run now answers the run its own transaction recorded.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. It reuses the error envelope
// fixture, whose cleanup is row-scoped. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventorySyncScheduleAPI_

//go:build integration

package ansible

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

type invSyncAPIFixture struct {
	*errorEnvelopeFixture
	conn *models.VCSConnection
}

func setupInventorySyncAPI(t *testing.T) *invSyncAPIFixture {
	t.Helper()
	f := setupErrorEnvelope(t)
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: f.orgID, Provider: models.VCSProviderGitHub, InstallationID: "4242", AccountName: "invsyncapi-" + uuid.NewString()[:8]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var ids []uuid.UUID
		f.db.Model(&models.AnsibleInventory{}).Where("vcs_connection_id = ?", conn.ID).Pluck("id", &ids)
		f.db.Where("inventory_id IN ?", ids).Delete(&models.WorkItem{})
		f.db.Where("inventory_id IN ?", ids).Delete(&models.AnsibleInventorySync{})
		f.db.Where("inventory_id IN ?", ids).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id IN ?", ids).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	return &invSyncAPIFixture{errorEnvelopeFixture: f, conn: conn}
}

// vcs inserts a VCS inventory of the fixture's organization; applied marks a file sync applied.
func (f *invSyncAPIFixture) vcs(t *testing.T, applied bool) *models.AnsibleInventory {
	t.Helper()
	inv := &models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.orgID, ProjectID: &f.projectID, Name: "invsyncapi-" + uuid.NewString()[:8], Type: models.InventoryTypeVCS,
		VCSConnectionID: &f.conn.ID, VCSRepository: "acme/inventory", InventoryPath: "hosts.yml",
	}
	if err := f.db.Create(inv).Error; err != nil {
		t.Fatal(err)
	}
	if applied {
		f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Updates(map[string]any{"last_sync_sequence": 1, "applied_sync_sequence": 1})
	}
	return inv
}

func (f *invSyncAPIFixture) do(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.Header.Set("X-Test-User", f.owner.ID.String())
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

type scheduleDoc struct {
	Data struct {
		ID            string         `json:"id"`
		Attributes    map[string]any `json:"attributes"`
		Relationships map[string]struct {
			Data *struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"data"`
		} `json:"relationships"`
	} `json:"data"`
	Errors []struct {
		Detail string `json:"detail"`
	} `json:"errors"`
}

func decodeSchedule(t *testing.T, rec *httptest.ResponseRecorder) scheduleDoc {
	t.Helper()
	var doc scheduleDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decoding %s: %v", rec.Body.String(), err)
	}
	return doc
}

func createBody(attrs map[string]any) map[string]any {
	base := map[string]any{"name": "invsyncapi-" + uuid.NewString()[:8], "schedule-type": "inventory_sync", "cron-expression": "*/5 * * * *", "timezone": "UTC"}
	for k, v := range attrs {
		base[k] = v
	}
	return map[string]any{"data": map[string]any{"type": "schedules", "attributes": base}}
}

func want400(t *testing.T, what string, rec *httptest.ResponseRecorder, detail string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Errorf("%s: %d, want 400; body %s", what, rec.Code, rec.Body.String())
		return
	}
	if doc := decodeSchedule(t, rec); len(doc.Errors) != 1 || doc.Errors[0].Detail != detail {
		t.Errorf("%s: errors %+v, want %q", what, doc.Errors, detail)
	}
}

// AC-07: create, read, enable and PATCH of an inventory_sync schedule.
func TestInventorySyncScheduleAPI_CreateEnableAndPatch(t *testing.T) {
	f := setupInventorySyncAPI(t)
	collection := "/organizations/" + f.orgName + "/ansible/schedules"
	inv := f.vcs(t, true)

	rec := f.do(t, http.MethodPost, collection, createBody(map[string]any{
		"inventory-id": inv.ID.String(), "job-template-id": nil, "inventory-source-id": nil, "playbook-id": nil, "workflow-id": nil,
	}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	created := decodeSchedule(t, rec)
	rel := created.Data.Relationships["inventory"]
	if created.Data.Attributes["inventory-id"] != inv.ID.String() || created.Data.Attributes["schedule-type"] != "inventory_sync" ||
		rel.Data == nil || rel.Data.Type != "ansible-inventories" || rel.Data.ID != inv.ID.String() {
		t.Fatalf("created: %s", rec.Body.String())
	}
	read := decodeSchedule(t, f.do(t, http.MethodGet, "/ansible/schedules/"+created.Data.ID, nil))
	if read.Data.Attributes["inventory-id"] != inv.ID.String() {
		t.Fatalf("read back: %+v", read.Data.Attributes)
	}

	var otherInv models.AnsibleInventory
	if err := f.db.Where("organization_id <> ? AND name LIKE 'errenv-inv-b-%'", f.orgID).Order("created_at DESC").First(&otherInv).Error; err != nil {
		t.Fatal(err)
	}
	pathless := f.vcs(t, true)
	f.db.Model(&models.AnsibleInventory{}).Where("id = ?", pathless.ID).Update("inventory_path", "")
	never := f.vcs(t, false)
	sourceOnly := f.vcs(t, false)
	src := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: sourceOnly.ID, Name: "gone", Type: models.InventorySourceTypeCustom}
	f.db.Create(src)
	at := time.Now()
	f.db.Create(&models.AnsibleInventorySync{InventoryID: sourceOnly.ID, SourceID: &src.ID, Status: models.InventorySyncStatusSuccessful, TriggeredBy: "manual", StartedAt: &at, FinishedAt: &at})
	f.db.Delete(&models.AnsibleInventorySource{}, "id = ?", src.ID)
	// A file sync that failed: its work item and history exist, nothing was applied.
	failedOnly := f.vcs(t, false)
	failedRun := &models.AnsibleInventorySync{InventoryID: failedOnly.ID, Status: models.InventorySyncStatusFailed, TriggeredBy: "manual", StartedAt: &at, FinishedAt: &at}
	if err := f.db.Create(failedRun).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.WorkItem{OrganizationID: f.orgID, Kind: models.WorkItemInventoryFileSync, InventoryID: &failedOnly.ID, Status: models.WorkItemStatusFailed, SyncSequence: 1, SyncRunID: &failedRun.ID, TriggeredBy: "manual"}).Error; err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name  string
		attrs map[string]any
		want  string
	}{
		{"missing inventory", map[string]any{"inventory-id": uuid.NewString()}, "inventory not found"},
		{"another organization's inventory", map[string]any{"inventory-id": otherInv.ID.String()}, "inventory not found"},
		{"static inventory", map[string]any{"inventory-id": f.inventoryID}, "only a VCS inventory with a repository and path can be synced on a schedule"},
		{"path-less inventory", map[string]any{"inventory-id": pathless.ID.String()}, "only a VCS inventory with a repository and path can be synced on a schedule"},
		{"never-applied inventory", map[string]any{"inventory-id": never.ID.String()}, "the inventory must sync successfully once before it can be synced on a schedule"},
		{"history only from a deleted source", map[string]any{"inventory-id": sourceOnly.ID.String()}, "the inventory must sync successfully once before it can be synced on a schedule"},
		{"no inventory", map[string]any{}, "inventory_id is required for inventory_sync schedules"},
		{"another target as well", map[string]any{"inventory-id": inv.ID.String(), "job-template-id": f.scheduleID}, "an inventory_sync schedule takes only inventory-id"},
		{"another target as an empty string", map[string]any{"inventory-id": inv.ID.String(), "workflow-id": ""}, "an inventory_sync schedule takes only inventory-id"},
		{"an inventory source as well", map[string]any{"inventory-id": inv.ID.String(), "inventory-source-id": f.sourceID}, "an inventory_sync schedule takes only inventory-id"},
		{"a playbook as well", map[string]any{"inventory-id": inv.ID.String(), "playbook-id": f.otherPlaybookID}, "an inventory_sync schedule takes only inventory-id"},
		{"only a failed file sync", map[string]any{"inventory-id": failedOnly.ID.String()}, "the inventory must sync successfully once before it can be synced on a schedule"},
	} {
		want400(t, "create, "+c.name, f.do(t, http.MethodPost, collection, createBody(c.attrs)), c.want)
	}

	// Enable refuses every target that lost its eligibility, and leaves the schedule disabled.
	const neverApplied = "the inventory must sync successfully once before it can be synced on a schedule"
	const notVCS = "only a VCS inventory with a repository and path can be synced on a schedule"
	staticID := uuid.MustParse(f.inventoryID)
	for _, c := range []struct {
		name   string
		target *uuid.UUID
		want   string
	}{
		{"null target", nil, "inventory not found"},
		{"another organization's inventory", &otherInv.ID, "inventory not found"},
		{"static inventory", &staticID, notVCS},
		{"path-less inventory", &pathless.ID, notVCS},
		{"never-applied inventory", &never.ID, neverApplied},
		{"history only from a deleted source", &sourceOnly.ID, neverApplied},
		{"only a failed file sync", &failedOnly.ID, neverApplied},
	} {
		f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", created.Data.ID).Updates(map[string]any{"status": "disabled", "inventory_id": c.target})
		want400(t, "enable, "+c.name, f.do(t, http.MethodPost, "/ansible/schedules/"+created.Data.ID+"/actions/enable", nil), c.want)
		var status string
		f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", created.Data.ID).Pluck("status", &status)
		if status != "disabled" {
			t.Errorf("enable, %s: status %s after a refused enable", c.name, status)
		}
	}
	f.db.Model(&models.AnsibleSchedule{}).Where("id = ?", created.Data.ID).Update("inventory_id", inv.ID)

	// PATCH refuses the type and every target, null included; a description alone is accepted.
	item := "/ansible/schedules/" + created.Data.ID
	for _, attrs := range []map[string]any{
		{"schedule-type": "job_template"},
		{"job-template-id": f.scheduleID},
		{"inventory-source-id": f.sourceID},
		{"playbook-id": f.otherPlaybookID},
		{"workflow-id": f.otherWorkflowID},
		{"inventory-id": never.ID.String()},
		{"inventory-id": nil},
	} {
		body := map[string]any{"data": map[string]any{"type": "schedules", "attributes": attrs}}
		want400(t, "PATCH "+mustJSON(t, attrs), f.do(t, http.MethodPatch, item, body), "a schedule's type and target cannot change")
	}
	for _, rel := range []any{map[string]any{"data": map[string]any{"type": "ansible-inventories", "id": never.ID.String()}}, map[string]any{"data": nil}} {
		body := map[string]any{"data": map[string]any{"type": "schedules", "attributes": map[string]any{}, "relationships": map[string]any{"inventory": rel}}}
		want400(t, "PATCH inventory relationship "+mustJSON(t, rel), f.do(t, http.MethodPatch, item, body), "a schedule's type and target cannot change")
	}
	ok := f.do(t, http.MethodPatch, item, map[string]any{"data": map[string]any{"type": "schedules", "attributes": map[string]any{"description": "nightly"}}})
	if ok.Code != http.StatusOK || decodeSchedule(t, ok).Data.Attributes["description"] != "nightly" {
		t.Fatalf("PATCH description = %d: %s", ok.Code, ok.Body.String())
	}
}

// AC-07: the schedule list's meta names the five types, also for an organization with none.
func TestInventorySyncScheduleAPI_ListMetaNamesTheTypes(t *testing.T) {
	f := setupInventorySyncAPI(t)
	want := []string{"job_template", "inventory_source", "playbook_sync", "workflow", "inventory_sync"}
	for _, org := range []string{f.orgName, f.otherOrg} {
		rec := f.do(t, http.MethodGet, "/organizations/"+org+"/ansible/schedules", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s = %d", org, rec.Code)
		}
		var doc struct {
			Meta struct {
				ScheduleTypes []string `json:"schedule-types"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Meta.ScheduleTypes; mustJSON(t, got) != mustJSON(t, want) {
			t.Errorf("list %s: schedule-types %v, want %v", org, got, want)
		}
	}
}

// AC-06: Run now answers the run its own transaction recorded, even when a later run commits before
// the response is written; a failed Run now answers 200 with its reason and keeps the cursor.
func TestInventorySyncScheduleAPI_RunNowAnswersItsOwnRun(t *testing.T) {
	f := setupInventorySyncAPI(t)
	inv := f.vcs(t, true)
	rec := f.do(t, http.MethodPost, "/organizations/"+f.orgName+"/ansible/schedules", createBody(map[string]any{"inventory-id": inv.ID.String()}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	id := decodeSchedule(t, rec).Data.ID
	runNow := "/ansible/schedules/" + id + "/actions/run-now"

	held, release := make(chan struct{}), make(chan struct{})
	// Only the first Run now is held; sync.Once would make the second wait for the first.
	var first0 atomic.Bool
	f.schedules.afterRunNow = func() {
		if first0.CompareAndSwap(false, true) {
			close(held)
			<-release
		}
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- f.do(t, http.MethodPost, runNow, nil) }()
	<-held
	f.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv.ID).Update("inventory_path", "")
	second := f.do(t, http.MethodPost, runNow, nil)
	if doc := decodeSchedule(t, second); second.Code != http.StatusOK || doc.Data.Attributes["last-run-status"] != "failed" {
		t.Fatalf("second Run now = %d: %s", second.Code, second.Body.String())
	}
	close(release)
	firstRec := <-first
	doc := decodeSchedule(t, firstRec)
	var items []models.WorkItem
	f.db.Where("inventory_id = ?", inv.ID).Find(&items)
	if firstRec.Code != http.StatusOK || doc.Data.Attributes["last-run-status"] != "pending" || len(items) != 1 ||
		doc.Data.Relationships["last-work-item"].Data == nil || doc.Data.Relationships["last-work-item"].Data.ID != items[0].ID {
		t.Fatalf("first Run now = %d: %s (work items %d)", firstRec.Code, firstRec.Body.String(), len(items))
	}
	fresh := decodeSchedule(t, f.do(t, http.MethodGet, "/ansible/schedules/"+id, nil))
	if fresh.Data.Attributes["last-run-status"] != "failed" || fresh.Data.Attributes["last-run-error"] != "the inventory has no repository to sync from" {
		t.Fatalf("fresh GET: %+v", fresh.Data.Attributes)
	}
	if _, has := fresh.Data.Relationships["last-work-item"]; has {
		t.Fatalf("fresh GET still names a work item: %+v", fresh.Data.Relationships)
	}
	f.schedules.afterRunNow = nil

	// A failed Run now: 200 with the reason, the cursor as stored before.
	before := fresh.Data.Attributes["next-run-at"]
	failed := f.do(t, http.MethodPost, runNow, nil)
	got := decodeSchedule(t, failed)
	if failed.Code != http.StatusOK || got.Data.Attributes["last-run-status"] != "failed" ||
		got.Data.Attributes["last-run-error"] != "the inventory has no repository to sync from" || got.Data.Attributes["next-run-at"] != before {
		t.Fatalf("failed Run now = %d: %s (cursor before %v)", failed.Code, failed.Body.String(), before)
	}
}
