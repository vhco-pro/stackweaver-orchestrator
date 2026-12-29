// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func workflowSyncSources(t *testing.T, f *workflowTemplateFixture) (own, sibling, shared uuid.UUID) {
	t.Helper()
	inventory := models.AnsibleInventory{
		ID: uuid.New(), OrganizationID: f.org, Name: "sync-permission-" + uuid.NewString(),
		Type: models.InventoryTypeStatic,
	}
	if err := f.db.Create(&inventory).Error; err != nil {
		t.Fatalf("creating the organization inventory: %v", err)
	}
	t.Cleanup(func() {
		if err := f.db.Delete(&inventory).Error; err != nil {
			t.Errorf("deleting the organization inventory: %v", err)
		}
	})
	sources := []models.AnsibleInventorySource{
		{ID: uuid.New(), InventoryID: f.ownInventory},
		{ID: uuid.New(), InventoryID: f.sibInventory},
		{ID: uuid.New(), InventoryID: inventory.ID},
	}
	for i := range sources {
		sources[i].Name = "sync-permission"
		sources[i].Type = models.InventorySourceTypeCustom
		sources[i].Enabled = true
	}
	t.Cleanup(func() {
		f.exec(t, "DELETE FROM ansible_workflow_nodes WHERE workflow_id = ? AND identifier LIKE 'sync-permission-%'", f.workflow)
		f.exec(t, "DELETE FROM ansible_inventory_sources WHERE id IN ?", []uuid.UUID{sources[0].ID, sources[1].ID, sources[2].ID})
	})
	if err := f.db.Create(&sources).Error; err != nil {
		t.Fatalf("creating inventory sources: %v", err)
	}
	return sources[0].ID, sources[1].ID, sources[2].ID
}

func seedWorkflowSyncNode(t *testing.T, f *workflowTemplateFixture, source uuid.UUID) uuid.UUID {
	t.Helper()
	node := models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeInventorySync,
		Identifier: "sync-permission-" + uuid.NewString(), InventorySourceID: &source,
	}
	if err := f.db.Create(&node).Error; err != nil {
		t.Fatalf("creating the sync node: %v", err)
	}
	return node.ID
}

func TestWorkflowSourcePermission(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own, sibling, shared := workflowSyncSources(t, f)
	for _, tc := range []struct {
		name          string
		createSource  uuid.UUID
		storedSource  uuid.UUID
		patchSource   uuid.UUID
		siblingAccess string
		manageAnsible bool
		wantCreate    int
		wantPatch     int
	}{
		{"own project", own, sibling, own, "", false, http.StatusCreated, http.StatusOK},
		{"sibling project without access", sibling, own, sibling, "", false, http.StatusForbidden, http.StatusForbidden},
		{"sibling project with read", sibling, own, sibling, "read", false, http.StatusForbidden, http.StatusForbidden},
		{"sibling project with write", sibling, own, sibling, "write", false, http.StatusCreated, http.StatusOK},
		{"organization inventory without manage", shared, own, shared, "", false, http.StatusForbidden, http.StatusForbidden},
		{"organization inventory with manage", shared, own, shared, "", true, http.StatusCreated, http.StatusOK},
		{"repeat the stored source", sibling, sibling, sibling, "", false, http.StatusForbidden, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants := map[uuid.UUID]string{f.projectID: "admin"}
			if tc.siblingAccess != "" {
				grants[f.sibling] = tc.siblingAccess
			}
			f.grant(t, &models.TeamOrganizationAccess{ManageAnsible: tc.manageAnsible}, grants)
			node := seedWorkflowSyncNode(t, f, tc.storedSource)
			identifier := "sync-permission-" + uuid.NewString()
			create := neighbourDocument(t, "ansible-workflow-nodes",
				map[string]any{"node-type": "inventory_sync", "identifier": identifier},
				map[string]string{"inventory-source": tc.createSource.String()}, nil)
			code, body := f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+f.workflow.String()+"/nodes", create)
			assertWorkflowSourceStatus(t, "creating a sync node", code, body, tc.wantCreate)
			var created int64
			if tc.wantCreate == http.StatusCreated {
				created = 1
			}
			if got := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ? AND identifier = ?", f.workflow, identifier); got != created {
				t.Errorf("created rows = %d, want %d", got, created)
			}

			patch := neighbourDocument(t, "ansible-workflow-nodes", map[string]any{"position-x": 12},
				map[string]string{"inventory-source": tc.patchSource.String()}, nil)
			code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.String(), patch)
			assertWorkflowSourceStatus(t, "updating a sync node", code, body, tc.wantPatch)
			source, position := tc.storedSource, 0
			if tc.wantPatch == http.StatusOK {
				source, position = tc.patchSource, 12
			}
			if f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ? AND inventory_source_id = ? AND position_x = ?", node, source, position) != 1 {
				t.Errorf("the node did not retain the expected source %s and position %d", source, position)
			}
		})
	}
}

func TestWorkflowSourcePermission_BehindAConcurrentEdit(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own, sibling, _ := workflowSyncSources(t, f)
	node := seedWorkflowSyncNode(t, f, sibling)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})

	patch := neighbourDocument(t, "ansible-workflow-nodes", nil, map[string]string{"inventory-source": sibling.String()}, nil)
	holder := holdRow(t, f.db, "ansible_workflow_nodes", node, "inventory_source_id = ?", own)
	var code int
	var body []byte
	done := inBackground(func() {
		code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node.String(), patch)
	})
	holder.commitBehind(t, f.db, done)

	assertWorkflowSourceStatus(t, "updating the locked sync node", code, body, http.StatusForbidden)
	if f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ? AND inventory_source_id = ?", node, own) != 1 {
		t.Error("the node lost the source saved by the concurrent edit")
	}
}

func assertWorkflowSourceStatus(t *testing.T, what string, code int, body []byte, want int) {
	t.Helper()
	assertStatus(t, what, code, body, want)
	if code == want && want == http.StatusForbidden && !bytes.Contains(body, []byte("You do not have permission to sync this inventory source")) {
		t.Errorf("%s returned a different refusal: %s", what, body)
	}
}
