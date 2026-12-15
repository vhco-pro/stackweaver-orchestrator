// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Workflow and workflow node PATCHes write only what they name, under the row's lock (#1330, D2):
// a link an inventory or template delete cleared while the edit was in flight stays cleared.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ansible/ -run 'TestWorkflowUpdate'

//go:build integration

package ansible

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// AC-06: a workflow rename behind a concurrent clearing of its inventory keeps it cleared.
func TestWorkflowUpdate_KeepsAConcurrentlyClearedInventory(t *testing.T) {
	f := setupRequestContract(t)
	if err := f.db.Exec("UPDATE ansible_workflows SET inventory_id = ? WHERE id = ?", f.inventoryID, f.workflowID).Error; err != nil {
		t.Fatal(err)
	}

	holder := holdRow(t, f.db, "ansible_workflows", f.workflowID, "inventory_id = NULL")
	var code int
	var body []byte
	done := inBackground(func() {
		code, _, body = f.call(t, http.MethodPatch, "/ansible/workflows/"+f.workflowID,
			`{"data":{"type":"ansible-workflows","attributes":{"name":"renamed behind a delete"}}}`)
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	var row models.AnsibleWorkflow
	if err := f.db.First(&row, "id = ?", f.workflowID).Error; err != nil {
		t.Fatal(err)
	}
	if row.Name != "renamed behind a delete" {
		t.Errorf("name %q, want the rename", row.Name)
	}
	if row.InventoryID != nil {
		t.Errorf("inventory_id %v, want NULL kept from the concurrent writer", *row.InventoryID)
	}
}

// AC-06: a node move behind a concurrent clearing of its job template keeps it cleared.
func TestWorkflowUpdate_ANodeMoveKeepsAConcurrentlyClearedTemplate(t *testing.T) {
	f := setupRequestContract(t)
	if err := f.db.Exec("UPDATE ansible_workflow_nodes SET job_template_id = ? WHERE id = ?", f.templateID, f.gateID).Error; err != nil {
		t.Fatal(err)
	}

	holder := holdRow(t, f.db, "ansible_workflow_nodes", f.gateID, "job_template_id = NULL")
	var code int
	var body []byte
	done := inBackground(func() {
		code, _, body = f.call(t, http.MethodPatch, "/ansible/workflow-nodes/"+f.gateID,
			`{"data":{"type":"ansible-workflow-nodes","attributes":{"position-x":321,"position-y":123}}}`)
	})
	holder.commitBehind(t, f.db, done)
	if code != http.StatusOK {
		t.Fatalf("PATCH = %d (%s)", code, body)
	}
	var row models.AnsibleWorkflowNode
	if err := f.db.First(&row, "id = ?", f.gateID).Error; err != nil {
		t.Fatal(err)
	}
	if row.PositionX != 321 || row.PositionY != 123 {
		t.Errorf("position %v,%v, want 321,123", row.PositionX, row.PositionY)
	}
	if row.JobTemplateID != nil {
		t.Errorf("job_template_id %v, want NULL kept from the concurrent writer", *row.JobTemplateID)
	}
}
