// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func (f *requestContractFixture) createRowCount(t *testing.T, model any, column, id string) int64 {
	t.Helper()
	var count int64
	if err := f.db.Model(model).Where(map[string]any{column: id}).Count(&count).Error; err != nil {
		t.Fatalf("counting %T rows: %v", model, err)
	}
	return count
}

func TestCreate_RefusesAnEmptyDocument(t *testing.T) {
	f := setupRequestContract(t)
	org := "/organizations/" + f.orgName + "/ansible"
	workflow := "/ansible/workflows/" + f.workflowID
	for _, route := range []struct {
		path, resourceType, column, id string
		model                          any
		emptyStatus                    int
	}{
		{org + "/playbooks", "ansible-playbooks", "project_id", f.projectID, &models.AnsiblePlaybook{}, 422},
		{org + "/job-templates", "ansible-job-templates", "project_id", f.projectID, &models.AnsibleJobTemplate{}, 422},
		{org + "/workflows", "ansible-workflows", "project_id", f.projectID, &models.AnsibleWorkflow{}, 400},
		{workflow + "/nodes", "ansible-workflow-nodes", "workflow_id", f.workflowID, &models.AnsibleWorkflowNode{}, 422},
		{workflow + "/edges", "ansible-workflow-edges", "workflow_id", f.workflowID, &models.AnsibleWorkflowEdge{}, 400},
	} {
		t.Run(route.resourceType, func(t *testing.T) {
			for _, request := range []struct {
				name, body, detail string
				want               int
			}{
				{"missing_data", "{}", fmt.Sprintf(`request body must be a JSON:API document: {"data": {"type": %q, "attributes": {...}}}`, route.resourceType), 400},
				{"wrong_type", `{"data":{"type":"x","attributes":{}}}`, fmt.Sprintf(`data.type must be %q (got "x")`, route.resourceType), 400},
				{"empty_attributes", workflowDocument(t, route.resourceType, map[string]any{}, nil), "", route.emptyStatus},
			} {
				t.Run(request.name, func(t *testing.T) {
					before := f.createRowCount(t, route.model, route.column, route.id)
					code, _, raw := f.call(t, http.MethodPost, route.path, request.body)
					if code != request.want {
						t.Errorf("status = %d, want %d (%s)", code, request.want, raw)
					} else if request.detail != "" && detail(t, raw) != request.detail {
						t.Errorf("want detail %q, got %s", request.detail, raw)
					}
					if after := f.createRowCount(t, route.model, route.column, route.id); after != before {
						t.Errorf("row count = %d, want %d", after, before)
					}
				})
			}
		})
	}
}

func TestCreate_RefusesMissingAnsibleAttributes(t *testing.T) {
	f := setupRequestContract(t)
	org := "/organizations/" + f.orgName + "/ansible"
	var template models.AnsibleJobTemplate
	if err := f.db.First(&template, "id = ?", f.templateID).Error; err != nil {
		t.Fatalf("reading the seeded template: %v", err)
	}
	playbooks := f.createRowCount(t, &models.AnsiblePlaybook{}, "project_id", f.projectID)
	templates := f.createRowCount(t, &models.AnsibleJobTemplate{}, "project_id", f.projectID)
	nodes := f.createRowCount(t, &models.AnsibleWorkflowNode{}, "workflow_id", f.workflowID)
	for _, request := range []struct {
		name, path, resourceType, attribute string
		attrs                               map[string]any
		rels                                map[string]string
	}{
		{"playbook without name", org + "/playbooks", "ansible-playbooks", "name", map[string]any{"name": " "}, nil},
		{
			"repository without connection", org + "/playbooks", "ansible-playbooks", "vcs-repository",
			map[string]any{"name": "unlinked", "vcs-repository": "owner/repo", "vcs-branch": "main"},
			nil,
		},
		{
			"connection without repository", org + "/playbooks", "ansible-playbooks", "vcs-repository",
			map[string]any{"name": "repo-missing"},
			map[string]string{"vcs-connection": f.connectionID},
		},
		{
			"template without name", org + "/job-templates", "ansible-job-templates", "name",
			map[string]any{},
			map[string]string{"playbook": template.PlaybookID.String(), "inventory": f.inventoryID},
		},
		{
			"node without type", "/ansible/workflows/" + f.workflowID + "/nodes", "ansible-workflow-nodes", "node-type",
			map[string]any{"identifier": "gate-2"},
			nil,
		},
		{
			"node without identifier", "/ansible/workflows/" + f.workflowID + "/nodes", "ansible-workflow-nodes", "identifier",
			map[string]any{"node-type": "approval", "identifier": " "},
			nil,
		},
	} {
		t.Run(request.name, func(t *testing.T) {
			body := workflowDocument(t, request.resourceType, request.attrs, request.rels)
			code, _, raw := f.call(t, http.MethodPost, request.path, body)
			var doc struct {
				Errors []struct {
					Source struct{ Pointer string } `json:"source"`
				} `json:"errors"`
			}
			if code != http.StatusUnprocessableEntity || json.Unmarshal(raw, &doc) != nil ||
				len(doc.Errors) != 1 || doc.Errors[0].Source.Pointer != attributePointer(request.attribute) {
				t.Errorf("got %d %s, want 422 at %s", code, raw, attributePointer(request.attribute))
			}
		})
	}
	if after := f.createRowCount(t, &models.AnsiblePlaybook{}, "project_id", f.projectID); after != playbooks {
		t.Errorf("playbook row count = %d, want %d", after, playbooks)
	}
	if after := f.createRowCount(t, &models.AnsibleJobTemplate{}, "project_id", f.projectID); after != templates {
		t.Errorf("job template row count = %d, want %d", after, templates)
	}
	if after := f.createRowCount(t, &models.AnsibleWorkflowNode{}, "workflow_id", f.workflowID); after != nodes {
		t.Errorf("workflow node row count = %d, want %d", after, nodes)
	}
}

func TestCreate_ConflictsOnTakenAnsibleNames(t *testing.T) {
	f := setupRequestContract(t)
	org := "/organizations/" + f.orgName + "/ansible"
	playbooks, templates := org+"/playbooks", org+"/job-templates"
	playbook := workflowDocument(t, "ansible-playbooks", map[string]any{"name": "duplicate-playbook"}, nil)
	doc := f.accepted(t, http.MethodPost, playbooks, playbook, http.StatusCreated)
	created := one(t, doc, "ansible-playbooks")
	template := workflowDocument(t, "ansible-job-templates", map[string]any{"name": "duplicate-template"},
		map[string]string{"playbook": created.ID, "inventory": f.inventoryID})
	f.accepted(t, http.MethodPost, templates, template, http.StatusCreated)

	for _, request := range []struct{ path, body string }{{playbooks, playbook}, {templates, template}} {
		code, _, raw := f.call(t, http.MethodPost, request.path, request.body)
		if code != http.StatusConflict {
			t.Errorf("POST %s = %d, want 409 (%s)", request.path, code, raw)
		}
	}
}

func TestCreate_WorkflowJobTemplateNodeRequiresIdentifier(t *testing.T) {
	f := setupRequestContract(t)
	path := "/ansible/workflows/" + f.workflowID + "/nodes"
	attrs := map[string]any{"node-type": "job_template", "position-x": 0, "position-y": 0}
	rels := map[string]string{"job-template": f.templateID}
	const resourceType = "ansible-workflow-nodes"
	code, _, raw := f.call(t, http.MethodPost, path, workflowDocument(t, resourceType, attrs, rels))
	if code != http.StatusUnprocessableEntity || detail(t, raw) != "identifier is required" {
		t.Fatalf("creating the node without an identifier: got %d %s, want 422", code, raw)
	}
	attrs["identifier"] = "prompt-step"
	doc := f.accepted(t, http.MethodPost, path, workflowDocument(t, resourceType, attrs, rels), http.StatusCreated)
	if identifier := one(t, doc, resourceType).Attributes["identifier"]; identifier != "prompt-step" {
		t.Errorf("identifier = %q, want prompt-step", identifier)
	}
}

func TestUpdate_RefusesInvalidAnsibleNames(t *testing.T) {
	f := setupRequestContract(t)
	var template models.AnsibleJobTemplate
	if err := f.db.First(&template, "id = ?", f.templateID).Error; err != nil {
		t.Fatalf("reading the seeded template: %v", err)
	}
	org := "/organizations/" + f.orgName + "/ansible"
	playbook := workflowDocument(t, "ansible-playbooks", map[string]any{"name": "taken"}, nil)
	f.accepted(t, http.MethodPost, org+"/playbooks", playbook, http.StatusCreated)
	jobTemplate := workflowDocument(t, "ansible-job-templates", map[string]any{"name": "taken"},
		map[string]string{"playbook": template.PlaybookID.String(), "inventory": f.inventoryID})
	f.accepted(t, http.MethodPost, org+"/job-templates", jobTemplate, http.StatusCreated)

	for _, resource := range []struct {
		typ, collection, id, noun string
		model                     any
	}{
		{"ansible-playbooks", "/ansible/playbooks", template.PlaybookID.String(), "playbook", &models.AnsiblePlaybook{}},
		{"ansible-job-templates", "/ansible/job-templates", f.templateID, "job template", &models.AnsibleJobTemplate{}},
	} {
		t.Run(resource.typ, func(t *testing.T) {
			var originalName string
			if err := f.db.Model(resource.model).Where("id = ?", resource.id).Pluck("name", &originalName).Error; err != nil {
				t.Fatalf("reading the seeded name: %v", err)
			}
			path := resource.collection + "/" + resource.id
			doc := f.accepted(t, http.MethodPatch, path,
				workflowDocument(t, resource.typ, map[string]any{"description": "Edited"}, nil), http.StatusOK)
			if name := one(t, doc, resource.typ).Attributes["name"]; name != originalName {
				t.Errorf("omitted name changed to %q, want %q", name, originalName)
			}
			for _, tc := range []struct {
				label, name, detail, pointer string
				status                       int
			}{
				{"blank", "", "name is required", attributePointer("name"), http.StatusUnprocessableEntity},
				{"taken", "taken", "A " + resource.noun + " with this name already exists in the project", "", http.StatusConflict},
			} {
				t.Run(tc.label, func(t *testing.T) {
					body := workflowDocument(t, resource.typ, map[string]any{"name": tc.name}, nil)
					code, _, raw := f.call(t, http.MethodPatch, path, body)
					var doc struct {
						Errors []struct {
							Detail string                   `json:"detail"`
							Source struct{ Pointer string } `json:"source"`
						} `json:"errors"`
					}
					if code != tc.status || json.Unmarshal(raw, &doc) != nil || len(doc.Errors) != 1 ||
						doc.Errors[0].Detail != tc.detail || doc.Errors[0].Source.Pointer != tc.pointer {
						t.Errorf("got %d %s, want %d with detail %q and pointer %q", code, raw, tc.status, tc.detail, tc.pointer)
					}
					var storedName string
					if err := f.db.Model(resource.model).Where("id = ?", resource.id).Pluck("name", &storedName).Error; err != nil {
						t.Fatalf("reading the stored name: %v", err)
					}
					if storedName != originalName {
						t.Errorf("stored name = %q, want %q", storedName, originalName)
					}
				})
			}
		})
	}
}
