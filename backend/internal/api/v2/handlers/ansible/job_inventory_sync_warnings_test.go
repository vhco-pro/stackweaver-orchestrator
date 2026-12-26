// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The ansible-jobs resource says when a job ran on inventory its update-on-launch syncs did not
// refresh (#908): one inventory-sync-warnings entry per source, in the resource's own kebab-case
// member naming, and an empty list for a job whose inventory was refreshed or never needed to be.

package ansible

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func encodeJobAttributes(t *testing.T, job *models.AnsibleJob) map[string]any {
	t.Helper()
	raw, err := json.Marshal(formatJobResponse(job, variableSetReads{organization: true, project: true}, ""))
	if err != nil {
		t.Fatalf("encoding job: %v", err)
	}
	var doc struct {
		Attributes map[string]any `json:"attributes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decoding job: %v", err)
	}
	return doc.Attributes
}

func TestJobResponseInventorySyncWarnings(t *testing.T) {
	sourceID := uuid.New()
	failedAt := time.Date(2026, 10, 16, 10, 4, 5, 0, time.UTC)
	lastGood := time.Date(2026, 10, 15, 8, 0, 0, 0, time.UTC)
	job := &models.AnsibleJob{
		ID:          uuid.New(),
		ProjectID:   uuid.New(),
		InventoryID: uuid.New(),
		Status:      models.AnsibleJobStatusSuccessful,
		InventorySyncWarnings: models.InventorySyncWarnings{
			{SourceID: sourceID, SourceName: "aws-prod", FailedAt: failedAt, Error: "credentials expired", LastSuccessfulSyncAt: &lastGood},
			{SourceID: uuid.New(), SourceName: "azure-dev", FailedAt: failedAt, Error: "plugin not found"},
		},
	}

	attrs := encodeJobAttributes(t, job)
	list, ok := attrs["inventory-sync-warnings"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("inventory-sync-warnings: got %#v, want two entries", attrs["inventory-sync-warnings"])
	}
	first, _ := list[0].(map[string]any)
	want := map[string]any{
		"source-id":               sourceID.String(),
		"source-name":             "aws-prod",
		"failed-at":               "2026-10-16T10:04:05Z",
		"error":                   "credentials expired",
		"last-successful-sync-at": "2026-10-15T08:00:00Z",
	}
	for k, v := range want {
		if first[k] != v {
			t.Errorf("%s: got %#v, want %#v", k, first[k], v)
		}
	}
	second, _ := list[1].(map[string]any)
	if v, present := second["last-successful-sync-at"]; !present || v != nil {
		t.Errorf("a source that never synced successfully: last-successful-sync-at is %#v (present %v), want null", v, present)
	}

	job.InventorySyncWarnings = nil
	attrs = encodeJobAttributes(t, job)
	empty, ok := attrs["inventory-sync-warnings"].([]any)
	if !ok || len(empty) != 0 {
		t.Errorf("a job without warnings: inventory-sync-warnings is %#v, want []", attrs["inventory-sync-warnings"])
	}
}

// A warning for the inventory's own repository file names its kind and no source; one for an inventory
// source has an empty kind.
func TestFormatJobResponse_InventoryFileWarning(t *testing.T) {
	sourceID := uuid.New()
	job := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: uuid.New(), InventoryID: uuid.New(), Status: models.AnsibleJobStatusSuccessful,
		InventorySyncWarnings: models.InventorySyncWarnings{
			{Kind: models.InventorySyncWarningInventoryFile, SourceName: "inventory file", FailedAt: time.Now(), Error: "the sync failed"},
			{SourceID: sourceID, SourceName: "aws-prod", FailedAt: time.Now(), Error: "the sync failed"},
		},
	}
	list, ok := encodeJobAttributes(t, job)["inventory-sync-warnings"].([]any)
	if !ok || len(list) != 2 {
		t.Fatalf("inventory-sync-warnings = %#v, want two entries", list)
	}
	for i, want := range []map[string]any{
		{"kind": "inventory_file", "source-id": "", "source-name": "inventory file"},
		{"kind": "", "source-id": sourceID.String(), "source-name": "aws-prod"},
	} {
		got, _ := list[i].(map[string]any)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("entry %d: %s = %#v, want %#v", i, k, got[k], v)
			}
		}
	}
}

// The three kinds of warning on the wire: only a source's has a source-id, and its kind is empty.
func TestFormatJobResponse_WarningKinds(t *testing.T) {
	sourceID := uuid.New()
	rebuilt := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	job := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: uuid.New(), InventoryID: uuid.New(), Status: models.AnsibleJobStatusSuccessful,
		InventorySyncWarnings: models.InventorySyncWarnings{
			{Kind: models.InventorySyncWarningInventoryFile, SourceName: "inventory file", FailedAt: time.Now(), Error: "the sync failed"},
			{Kind: "constructed_rebuild", SourceName: "constructed inventory", FailedAt: time.Now(), Error: "the sync was canceled", LastSuccessfulSyncAt: &rebuilt},
			{SourceID: sourceID, SourceName: "aws-prod", FailedAt: time.Now(), Error: "the sync failed"},
		},
	}
	list, ok := encodeJobAttributes(t, job)["inventory-sync-warnings"].([]any)
	if !ok || len(list) != 3 {
		t.Fatalf("inventory-sync-warnings = %#v, want three entries", list)
	}
	for i, want := range []map[string]any{
		{"kind": "inventory_file", "source-id": "", "source-name": "inventory file", "last-successful-sync-at": nil},
		{"kind": "constructed_rebuild", "source-id": "", "source-name": "constructed inventory", "error": "the sync was canceled", "last-successful-sync-at": "2026-12-20T08:00:00Z"},
		{"kind": "", "source-id": sourceID.String(), "source-name": "aws-prod", "last-successful-sync-at": nil},
	} {
		got, _ := list[i].(map[string]any)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("entry %d: %s = %#v, want %#v", i, k, got[k], v)
			}
		}
	}
}
