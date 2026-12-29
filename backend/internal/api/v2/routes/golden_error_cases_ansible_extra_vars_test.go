// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

const extraVarsRangeCase = "extra-vars-number-out-of-range"

func init() {
	const (
		orgRoutes = "/api/v2/organizations/:name/ansible"
		template  = "/api/v2/ansible/job-templates/:id"
		workflow  = "/api/v2/ansible/workflows/:id"
		invalid   = `{"nested":{"values":[1e131072]}}`
	)
	object := func() map[string]any {
		return map[string]any{"extra-vars": json.RawMessage(invalid)}
	}
	text := func() map[string]any {
		return map[string]any{"extra-vars": invalid}
	}
	schedule := func() map[string]any {
		return map[string]any{"config": map[string]any{"extra_vars": json.RawMessage(invalid)}}
	}
	type prepareDocument func(*testing.T, *writeRun, map[string]any, map[string]any)
	relateJobInputs := func(t *testing.T, w *writeRun, doc, attrs map[string]any) {
		attrs["name"] = "golden-extra-vars-refused"
		related(doc, "project", "projects", ansibleProject(t, w))
		related(doc, "playbook", "ansible-playbooks", w.id("playbooks"))
		related(doc, "inventory", "ansible-inventories", w.id("inventories"))
	}
	for _, tc := range []struct {
		route, kind string
		attributes  func() map[string]any
		prepare     prepareDocument
	}{
		{"POST " + orgRoutes + "/job-templates", "ansible-job-templates", object, relateJobInputs},
		{"PATCH " + template, "ansible-job-templates", object, nil},
		{"POST " + template + "/launch", "ansible-jobs", object, func(t *testing.T, w *writeRun, _, _ map[string]any) {
			ansibleStored(t, w, "UPDATE ansible_job_templates SET ask_variables_on_launch = true WHERE id = ?", w.id("job-templates"))
		}},
		{"POST " + orgRoutes + "/jobs", "ansible-jobs", object, relateJobInputs},
		{"POST /api/v2/ansible/inventories/:id/actions/run-command", "ansible-jobs", object, func(_ *testing.T, _ *writeRun, _, attrs map[string]any) {
			attrs["module"] = "ping"
		}},
		{"POST " + orgRoutes + "/workflows", "ansible-workflows", text, func(t *testing.T, w *writeRun, doc, attrs map[string]any) {
			attrs["name"] = "golden-extra-vars-refused"
			related(doc, "project", "projects", ansibleProject(t, w))
		}},
		{"PATCH " + workflow, "ansible-workflows", text, nil},
		{"POST " + workflow + "/launch", "ansible-workflow-jobs", object, func(t *testing.T, w *writeRun, _, _ map[string]any) {
			ansibleStored(t, w, "UPDATE ansible_workflows SET ask_variables_on_launch = true WHERE id = ?", w.id("workflows"))
		}},
		{"POST " + workflow + "/nodes", "ansible-workflow-nodes", text, func(_ *testing.T, _ *writeRun, _, attrs map[string]any) {
			attrs["identifier"] = "golden-extra-vars-refused"
			attrs["node-type"] = "approval"
		}},
		{"PATCH /api/v2/ansible/workflow-nodes/:id", "ansible-workflow-nodes", text, nil},
		{"POST " + orgRoutes + "/schedules", "schedules", schedule, func(t *testing.T, w *writeRun, _, attrs map[string]any) {
			ansiblePrompts(t, w)
			attrs["name"] = "golden-extra-vars-refused"
			attrs["schedule-type"] = "job_template"
			attrs["job-template-id"] = w.id("job-templates")
			attrs["cron-expression"] = "30 3 * * 1-5"
			attrs["timezone"] = "Europe/Brussels"
		}},
		{"PATCH /api/v2/ansible/schedules/:schedule_id", "schedules", schedule, nil},
	} {
		summary := "Extra vars contain a number outside the range the database can store."
		if tc.kind == "schedules" {
			summary = "Schedule config.extra_vars contains a number outside the range the database can store."
		}
		registerErrorCases(errorCase{
			route: tc.route, name: extraVarsRangeCase, summary: summary, status: http.StatusUnprocessableEntity,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				method, path, _ := strings.Cut(tc.route, " ")
				attrs := tc.attributes()
				doc := document(tc.kind, attrs)
				if tc.prepare != nil {
					tc.prepare(t, w, doc, attrs)
				}
				target := w.path(path)
				if path == "/api/v2/ansible/workflow-nodes/:id" {
					target = "/api/v2/ansible/workflow-nodes/" + ansibleSeededNode(t, w)
				}
				return w.jsonRequest(t, method, target, doc)
			},
		})
	}
}

func TestOpenAPIExtraVarsRangeRefusals(t *testing.T) {
	root, err := filepath.Abs("../../../../..")
	if err != nil {
		t.Fatalf("locating the repository: %v", err)
	}
	spec := loadSpec(t, root)
	for _, tc := range []struct {
		route string
		field string
	}{
		{"POST /api/v2/organizations/:name/ansible/job-templates", "extra-vars"},
		{"PATCH /api/v2/ansible/job-templates/:id", "extra-vars"},
		{"POST /api/v2/ansible/job-templates/:id/launch", "extra-vars"},
		{"POST /api/v2/organizations/:name/ansible/jobs", "extra-vars"},
		{"POST /api/v2/ansible/inventories/:id/actions/run-command", "extra-vars"},
		{"POST /api/v2/organizations/:name/ansible/workflows", "extra-vars"},
		{"PATCH /api/v2/ansible/workflows/:id", "extra-vars"},
		{"POST /api/v2/ansible/workflows/:id/launch", "extra-vars"},
		{"POST /api/v2/ansible/workflows/:id/nodes", "extra-vars"},
		{"PATCH /api/v2/ansible/workflow-nodes/:id", "extra-vars"},
		{"POST /api/v2/organizations/:name/ansible/schedules", "config.extra_vars"},
		{"PATCH /api/v2/ansible/schedules/:schedule_id", "config.extra_vars"},
	} {
		t.Run(tc.route, func(t *testing.T) {
			method, path, _ := strings.Cut(tc.route, " ")
			var operation struct {
				Responses map[string]struct {
					Content map[string]struct {
						Examples map[string]struct {
							Value jsonapi.ErrorDocument
						}
					}
				}
			}
			if err := json.Unmarshal(spec.Paths[ginToOpenAPI(path)][strings.ToLower(method)], &operation); err != nil {
				t.Fatalf("reading the documented operation: %v", err)
			}
			example, ok := operation.Responses["422"].Content["application/json"].Examples[extraVarsRangeCase]
			if !ok {
				t.Fatalf("missing 422 example %q", extraVarsRangeCase)
			}
			pointer := "/data/attributes/" + strings.ReplaceAll(tc.field, ".", "/")
			detail := "data.attributes." + tc.field + " holds a number outside the range the database can store"
			errors := example.Value.Errors
			if len(errors) != 1 {
				t.Fatalf("422 example has %d errors, want one", len(errors))
			}
			refusal := errors[0]
			if refusal.Status != "422" || refusal.Source == nil || refusal.Source.Pointer != pointer || refusal.Detail == nil || *refusal.Detail != detail {
				t.Errorf("422 example does not document the range refusal for %s", tc.field)
			}
		})
	}
}
