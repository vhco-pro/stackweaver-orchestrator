// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// A key saves the steps of a workflow only within its scope and level, and what it is refused
// stores nothing.
func TestWorkflowGraph_Keys(t *testing.T) {
	f := setupScopedTokens(t)
	workflow := models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: f.project.ID, Name: "graph-" + uuid.NewString()[:8]}
	if err := f.h.db.Create(&workflow).Error; err != nil {
		t.Fatalf("seed a workflow: %v", err)
	}
	path := "/api/v2/ansible/workflows/" + workflow.ID.String()
	org, project, other := "org:"+f.org.ID.String(), "project:"+f.project.ID.String(), "project:"+f.other.ID.String()
	owner := f.scopedKey(t, org+":admin")
	steps := func() (n int64) {
		f.h.db.Model(&models.AnsibleWorkflowNode{}).Where("workflow_id = ?", workflow.ID).Count(&n)
		return n
	}

	for _, tc := range []struct {
		name, token string
		want        []int
	}{
		{"an organization key that writes", f.scopedKey(t, org+":write"), []int{http.StatusOK}},
		{"a key of the workflow's project that writes", f.scopedKey(t, project+":write"), []int{http.StatusOK}},
		{"an organization key that reads", f.scopedKey(t, org+":read"), []int{http.StatusForbidden}},
		{"a key of the workflow's project that reads", f.scopedKey(t, project+":read"), []int{http.StatusForbidden}},
		{"a key of another project", f.scopedKey(t, other+":admin"), []int{http.StatusForbidden, http.StatusNotFound}},
		{"a key of another organization", otherOrgToken(t, f), []int{http.StatusForbidden, http.StatusNotFound}},
		{"no key", "", []int{http.StatusUnauthorized}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := f.do(t, owner, http.MethodGet, path, nil)
			var stored struct {
				Data struct {
					Attributes struct {
						Revision string `json:"graph-revision"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(read.Body.Bytes(), &stored); err != nil || stored.Data.Attributes.Revision == "" {
				t.Fatalf("read the workflow: %d %s", read.Code, read.Body)
			}
			before := steps()
			rec := f.do(t, tc.token, http.MethodPut, path+"/graph", map[string]any{"data": map[string]any{
				"type": "ansible-workflows", "id": workflow.ID.String(),
				"attributes": map[string]any{"graph-revision": stored.Data.Attributes.Revision},
				"relationships": map[string]any{
					"nodes": map[string]any{"data": []any{map[string]any{
						"type": "ansible-workflow-nodes", "lid": "gate",
						"attributes": map[string]any{"node-type": "approval", "identifier": strings.ReplaceAll(tc.name, " ", "-")},
					}}},
					"edges": map[string]any{"data": []any{}},
				},
			}})
			allowed := false
			for _, code := range tc.want {
				allowed = allowed || rec.Code == code
			}
			if !allowed {
				t.Fatalf("the save answers %d, want one of %v: %s", rec.Code, tc.want, rec.Body)
			}
			if rec.Code != http.StatusOK && (steps() != before || strings.Contains(rec.Body.String(), stored.Data.Attributes.Revision)) {
				t.Errorf("a refused save stored something or named the revision: %s", rec.Body)
			}
			if rec.Code == http.StatusOK && steps() != 1 {
				t.Errorf("%d steps are stored, want the one that was sent", steps())
			}
		})
	}
}
