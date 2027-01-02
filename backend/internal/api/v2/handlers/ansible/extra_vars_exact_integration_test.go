// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

const (
	exactExtraVarsFixture = `{"nested":{"values":[9007199254740993,1.0,0.1234567890123456789,1.230e-5,"9007199254740993",null,true]}}`
	extraVarsFirstNumber  = "9007199254740993"
	extraVarsUpdateNumber = "9007199254740995"
	extraVarsSQLExponent  = "0.00001230"
)

func exactExtraVarsResource(t *testing.T, body []byte) storedAsSentResource {
	t.Helper()
	var doc struct {
		Data storedAsSentResource `json:"data"`
	}
	if err := jsonexact.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the response: %v", err)
	}
	if _, err := uuid.Parse(doc.Data.ID); err != nil {
		t.Fatalf("response has no resource ID: %v (%s)", err, body)
	}
	return doc.Data
}

func extraVarsObject(t *testing.T, attrs map[string]any) map[string]any {
	t.Helper()
	vars, ok := attrs["extra-vars"].(map[string]any)
	if !ok {
		t.Fatalf("extra-vars is %v (%T), want an object", attrs["extra-vars"], attrs["extra-vars"])
	}
	return vars
}

func extraVarsFromString(t *testing.T, attrs map[string]any) map[string]any {
	t.Helper()
	text, ok := attrs["extra-vars"].(string)
	if !ok {
		t.Fatalf("extra-vars is %v (%T), want a JSON string", attrs["extra-vars"], attrs["extra-vars"])
	}
	var vars map[string]any
	if err := jsonexact.Unmarshal([]byte(text), &vars); err != nil || vars == nil {
		t.Fatalf("extra-vars string %q is not a JSON object: %v", text, err)
	}
	return vars
}

func wantExactExtraVars(t *testing.T, where string, vars map[string]any, firstNumber string) {
	t.Helper()
	nested, _ := vars["nested"].(map[string]any)
	values, _ := nested["values"].([]any)
	if len(vars) != 1 || len(nested) != 1 || len(values) != 7 {
		t.Fatalf("%s: extra vars do not have the fixture shape: %v", where, vars)
	}
	wantSpelling(t, where, vars, map[string]string{
		"nested.values.0": firstNumber, "nested.values.1": "1.0",
		"nested.values.2": "0.1234567890123456789", "nested.values.3": extraVarsSQLExponent,
	})
	if values[4] != extraVarsFirstNumber || values[5] != nil || values[6] != true {
		t.Errorf("%s: extra vars lost the string, null or boolean: %#v", where, values[4:])
	}
}

func wantExtraVarsJSONB(t *testing.T, db *gorm.DB, table, id, firstNumber string) {
	t.Helper()
	type leaf struct {
		Text string
		Kind string
	}
	var got []leaf
	// Callers supply a fixed table name. The ordinal is the index in nested.values plus one.
	path := "{nested,values}"
	column := "extra_vars"
	if table == "ansible_schedules" {
		column, path = "config", "{extra_vars,nested,values}"
	}
	query := fmt.Sprintf(`SELECT COALESCE(item.value #>> '{}', '') AS text, jsonb_typeof(item.value) AS kind
		FROM %s CROSS JOIN LATERAL
		jsonb_array_elements(%s #> '%s') WITH ORDINALITY AS item(value, position)
		WHERE id = ? ORDER BY item.position`, table, column, path)
	if err := db.Raw(query, id).Scan(&got).Error; err != nil {
		t.Fatalf("reading extra_vars in %s: %v", table, err)
	}
	want := []leaf{
		{firstNumber, "number"},
		{"1.0", "number"},
		{"0.1234567890123456789", "number"},
		{extraVarsSQLExponent, "number"},
		{extraVarsFirstNumber, "string"},
		{"", "null"},
		{"true", "boolean"},
	}
	if len(got) != len(want) {
		t.Fatalf("%s nested.values has %d values, want %d", table, len(got), len(want))
	}
	for i, expected := range want {
		if got[i] != expected {
			t.Errorf("%s nested.values[%d] = %q (%s), want %q (%s)", table, i,
				got[i].Text, got[i].Kind, expected.Text, expected.Kind)
		}
	}
}

func wantEmptyExtraVarsJSONB(t *testing.T, db *gorm.DB, table, id string) {
	t.Helper()
	var got string
	if err := db.Raw(fmt.Sprintf(`SELECT extra_vars::text FROM %s WHERE id = ?`, table), id).Scan(&got).Error; err != nil {
		t.Fatalf("reading extra_vars in %s: %v", table, err)
	}
	if got != "{}" {
		t.Errorf("extra_vars in %s = %q, want {}", table, got)
	}
}

func TestExtraVarsExact_DirectJob(t *testing.T) {
	f := setupDirectLaunch(t)
	token := f.projectKey(t, f.owner.ID, f.p, "write")
	relationships := map[string]string{"playbook": f.playbookP, "inventory": f.inventoryP}
	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "nested values", value: exactExtraVarsFixture},
		{name: "omitted"},
		{name: "null", value: "null"},
		{name: "empty", value: "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := map[string]any{"name": "exact-extra-vars-" + uuid.NewString()[:8]}
			if tc.value != "" {
				attrs["extra-vars"] = json.RawMessage(tc.value)
			}
			code, body := f.send(t, token, workflowDocument(t, "ansible-jobs", attrs, relationships))
			if code != http.StatusCreated {
				t.Fatalf("job create = %d, want 201 (%s)", code, body)
			}
			created := exactExtraVarsResource(t, body)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/ansible/jobs/"+created.ID, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			f.router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("job read = %d, want 200 (%s)", rec.Code, rec.Body.Bytes())
			}
			read := exactExtraVarsResource(t, rec.Body.Bytes())
			if tc.value == exactExtraVarsFixture {
				wantExactExtraVars(t, "job create", extraVarsObject(t, created.Attributes), extraVarsFirstNumber)
				wantExtraVarsJSONB(t, f.db, "ansible_jobs", created.ID, extraVarsFirstNumber)
				wantExactExtraVars(t, "job read", extraVarsObject(t, read.Attributes), extraVarsFirstNumber)
				return
			}
			wantEmptyExtraVarsJSONB(t, f.db, "ansible_jobs", created.ID)
			for _, resource := range []storedAsSentResource{created, read} {
				if vars := extraVarsObject(t, resource.Attributes); len(vars) != 0 {
					t.Errorf("job extra-vars = %v, want {}", vars)
				}
			}
		})
	}
}

func TestExtraVarsExact_WorkflowAndNode(t *testing.T) {
	f := setupWorkflowUpdate(t)
	const workflows = "/api/v2/ansible/workflows/"
	nodes := workflows + f.workflowID.String() + "/nodes"
	for _, resource := range []struct {
		name, table, resourceType, createPath, patchPath string
		row                                              any
	}{
		{"workflow", "ansible_workflows", "ansible-workflows", "/api/v2/organizations/" + f.orgName + "/ansible/workflows", workflows, &models.AnsibleWorkflow{}},
		{"node", "ansible_workflow_nodes", "ansible-workflow-nodes", nodes, "/api/v2/ansible/workflow-nodes/", &models.AnsibleWorkflowNode{}},
	} {
		t.Run(resource.name, func(t *testing.T) {
			call := func(t *testing.T, method, path, body string, status int) []byte {
				t.Helper()
				code, response := storedAsSentCall(t, f.router, method, path, f.owner, body)
				if code != status {
					t.Fatalf("%s %s = %d, want %d (%s)", method, path, code, status, response)
				}
				return response
			}
			create := func(t *testing.T, vars map[string]any) storedAsSentResource {
				t.Helper()
				name := "exact-extra-vars-" + uuid.NewString()[:8]
				var relationships map[string]string
				if resource.name == "workflow" {
					vars["name"] = name
					relationships = map[string]string{"project": f.projectID}
				} else {
					vars["identifier"] = name
					vars["node-type"] = "approval"
				}
				body := workflowDocument(t, resource.resourceType, vars, relationships)
				created := exactExtraVarsResource(t, call(t, http.MethodPost, resource.createPath, body, http.StatusCreated))
				t.Cleanup(func() {
					if err := f.db.Where("id = ?", created.ID).Delete(resource.row).Error; err != nil {
						t.Errorf("deleting fixture %s: %v", resource.name, err)
					}
				})
				return created
			}
			created := create(t, map[string]any{"extra-vars": exactExtraVarsFixture})
			read := func(t *testing.T, id string) map[string]any {
				t.Helper()
				if resource.name == "workflow" {
					body := call(t, http.MethodGet, workflows+id, "", http.StatusOK)
					return extraVarsFromString(t, exactExtraVarsResource(t, body).Attributes)
				}
				var doc struct {
					Data []storedAsSentResource `json:"data"`
				}
				if err := jsonexact.Unmarshal(call(t, http.MethodGet, nodes, "", http.StatusOK), &doc); err != nil {
					t.Fatalf("decoding the node list: %v", err)
				}
				for _, node := range doc.Data {
					if node.ID == id {
						return extraVarsFromString(t, node.Attributes)
					}
				}
				t.Fatalf("node %s missing from the list", id)
				return nil
			}
			patch := func(patchAttrs map[string]any) map[string]any {
				t.Helper()
				body := workflowDocument(t, resource.resourceType, patchAttrs, nil)
				return extraVarsFromString(t, exactExtraVarsResource(t, call(t, http.MethodPatch, resource.patchPath+created.ID, body, http.StatusOK)).Attributes)
			}
			wantExactExtraVars(t, "create", extraVarsFromString(t, created.Attributes), extraVarsFirstNumber)
			wantExtraVarsJSONB(t, f.db, resource.table, created.ID, extraVarsFirstNumber)
			wantExactExtraVars(t, "read after create", read(t, created.ID), extraVarsFirstNumber)

			replacement := strings.Replace(exactExtraVarsFixture, extraVarsFirstNumber, extraVarsUpdateNumber, 1)
			wantExactExtraVars(t, "update", patch(map[string]any{"extra-vars": replacement}), extraVarsUpdateNumber)
			wantExtraVarsJSONB(t, f.db, resource.table, created.ID, extraVarsUpdateNumber)
			wantExactExtraVars(t, "read after update", read(t, created.ID), extraVarsUpdateNumber)

			for _, update := range []struct {
				name  string
				attrs map[string]any
			}{
				{"omitted extra-vars", map[string]any{}},
				{"null extra-vars", map[string]any{"extra-vars": nil}},
			} {
				wantExactExtraVars(t, update.name, patch(update.attrs), extraVarsUpdateNumber)
				wantExtraVarsJSONB(t, f.db, resource.table, created.ID, extraVarsUpdateNumber)
			}
			for _, value := range []string{"", "{}"} {
				patch(map[string]any{"extra-vars": replacement})
				if vars := patch(map[string]any{"extra-vars": value}); len(vars) != 0 {
					t.Errorf("PATCH with extra-vars %q returned %v, want {}", value, vars)
				}
				wantEmptyExtraVarsJSONB(t, f.db, resource.table, created.ID)
				if vars := read(t, created.ID); len(vars) != 0 {
					t.Errorf("read after clearing extra-vars = %v, want {}", vars)
				}
			}
			for _, tc := range []struct {
				name  string
				attrs map[string]any
			}{
				{"omitted on create", map[string]any{}},
				{"null on create", map[string]any{"extra-vars": nil}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					created := create(t, tc.attrs)
					if written, readback := extraVarsFromString(t, created.Attributes), read(t, created.ID); len(written) != 0 || len(readback) != 0 {
						t.Errorf("extra-vars = %v on create, %v on read, want {}", written, readback)
					}
					wantEmptyExtraVarsJSONB(t, f.db, resource.table, created.ID)
				})
			}
		})
	}
}

func wantExactJob(t *testing.T, f *promptsFixture, code int, body []byte) string {
	t.Helper()
	if code != http.StatusCreated {
		t.Fatalf("launch = %d, want 201 (%s)", code, body)
	}
	id := exactExtraVarsResource(t, body).ID
	wantExtraVarsJSONB(t, f.db, "ansible_jobs", id, extraVarsFirstNumber)
	code, body = f.call(t, http.MethodGet, "/api/v2/ansible/jobs/"+id, "")
	if code != http.StatusOK {
		t.Fatalf("job read = %d, want 200 (%s)", code, body)
	}
	wantExactExtraVars(t, "job read", extraVarsObject(t, exactExtraVarsResource(t, body).Attributes), extraVarsFirstNumber)
	return id
}

func TestExtraVarsExact_AdHocAndRelaunch(t *testing.T) {
	f := setupPrompts(t)
	code, body := f.command(t, f.ownInventory, map[string]any{"extra-vars": json.RawMessage(exactExtraVarsFixture)})
	id := wantExactJob(t, f, code, body)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+id+"/actions/relaunch", "")
	wantExactJob(t, f, code, body)

	code, body = f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
		workflowDocument(t, "ansible-jobs", map[string]any{"name": "exact-direct", "extra-vars": json.RawMessage(exactExtraVarsFixture)},
			map[string]string{"playbook": f.playbook, "inventory": f.inventory.String()}))
	id = wantExactJob(t, f, code, body)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/jobs/"+id+"/actions/relaunch", "")
	wantExactJob(t, f, code, body)
}

func TestExtraVarsExact_TemplateSlicesAndCallback(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t, "ask-variables-on-launch")
	f.exec(t, `UPDATE ansible_job_templates SET job_slice_count = 2,
		extra_vars = '{"collision":9007199254740991,"template_only":9007199254740997}' WHERE id = ?`, f.template)
	dbtest.InventoryHosts(t, f.db, f.inventory, 2)
	vars := strings.TrimSuffix(exactExtraVarsFixture, "}") + `,"collision":9007199254740995}`
	code, body := f.launch(t, map[string]any{"extra-vars": json.RawMessage(vars)})
	if code != http.StatusCreated {
		t.Fatalf("slice launch = %d, want 201 (%s)", code, body)
	}
	var jobs []models.AnsibleJob
	if err := f.db.Where("template_id = ?", f.template).Order("slice_number").Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("launch stored %d slices, want 2", len(jobs))
	}
	for i, job := range jobs {
		if job.SliceNumber != i+1 {
			t.Errorf("slice %d has number %d", i+1, job.SliceNumber)
		}
		wantExtraVarsJSONB(t, f.db, "ansible_jobs", job.ID.String(), extraVarsFirstNumber)
		wantSpelling(t, "slice", job.ExtraVars, map[string]string{
			"collision": "9007199254740995", "template_only": "9007199254740997",
		})
	}

	f.exec(t, `UPDATE ansible_job_templates SET extra_vars = ?::jsonb, allow_callbacks = true,
		host_config_key = 'callback-key' WHERE id = ?`, exactExtraVarsFixture, f.template)
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: "10.0.0.7", Enabled: true}
	if err := f.db.Create(host).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleInventoryHost{}, "id = ?", host.ID) })
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/callback/"+f.template.String(), strings.NewReader(`{"host_config_key":"callback-key"}`))
	req.RemoteAddr = "10.0.0.7:4000"
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	id := wantExactJob(t, f, rec.Code, rec.Body.Bytes())
	var job models.AnsibleJob
	if err := f.db.First(&job, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if job.Limit != host.Name || job.CallbackAddress != host.Name || job.SliceCount != 1 {
		t.Errorf("callback stored limit %q, address %q, and %d slices", job.Limit, job.CallbackAddress, job.SliceCount)
	}
}

func TestExtraVarsExact_ReplaysTheTemplatesOwnNumber(t *testing.T) {
	f := setupPrompts(t)
	f.prompts(t)
	f.exec(t, `UPDATE ansible_job_templates SET extra_vars = '{"n":1000}' WHERE id = ?`, f.template)
	code, body := f.launch(t, map[string]any{"extra-vars": json.RawMessage(`{"n":1e3}`)})
	job := f.job(t, code, body)
	wantSpelling(t, "template launch", job.ExtraVars, map[string]string{"n": "1000"})
}

func TestExtraVarsExact_WorkflowLaunch(t *testing.T) {
	f := setupPrompts(t)
	workflow := f.workflow(t, true)
	f.exec(t, `UPDATE ansible_workflows SET extra_vars =
		'{"default_and_launch":9007199254740991,"snapshot_and_node":9007199254740997,"workflow_only":9007199254740999}' WHERE id = ?`, workflow.ID)
	f.exec(t, `UPDATE ansible_workflow_nodes SET extra_vars =
		'{"snapshot_and_node":9007199254741001,"node_and_template":9007199254741003,"node_only":9007199254741005}' WHERE workflow_id = ?`, workflow.ID)
	f.exec(t, `UPDATE ansible_job_templates SET extra_vars =
		'{"node_and_template":9007199254741007,"template_only":9007199254741009}' WHERE id = ?`, f.template)
	f.prompts(t, "ask-variables-on-launch")
	extra := strings.TrimSuffix(exactExtraVarsFixture, "}") + `,"default_and_launch":9007199254740995,"launch_only":9007199254741011}`
	code, body := f.call(t, http.MethodPost, "/api/v2/ansible/workflows/"+workflow.ID.String()+"/launch",
		workflowDocument(t, "ansible-workflow-jobs", map[string]any{"extra-vars": json.RawMessage(extra)}, nil))
	if code != http.StatusCreated {
		t.Fatalf("workflow launch = %d, want 201 (%s)", code, body)
	}
	runID := exactExtraVarsResource(t, body).ID
	wantExtraVarsJSONB(t, f.db, "ansible_workflow_jobs", runID, extraVarsFirstNumber)
	var run models.AnsibleWorkflowJob
	if err := f.db.First(&run, "id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	runVars := make(map[string]any)
	if err := jsonexact.Unmarshal(run.ExtraVars, &runVars); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"default_and_launch": "9007199254740995", "snapshot_and_node": "9007199254740997",
		"workflow_only": "9007199254740999", "launch_only": "9007199254741011",
	}
	wantSpelling(t, "workflow snapshot", runVars, want)
	for _, name := range []string{"node_and_template", "node_only", "template_only"} {
		if _, ok := runVars[name]; ok {
			t.Errorf("workflow snapshot includes %s", name)
		}
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "workflow_job_id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	wantExtraVarsJSONB(t, f.db, "ansible_jobs", job.ID.String(), extraVarsFirstNumber)
	want["node_and_template"], want["node_only"], want["template_only"] = "9007199254741003", "9007199254741005", "9007199254741009"
	wantSpelling(t, "workflow job", job.ExtraVars, want)

	f.exec(t, "UPDATE ansible_workflow_jobs SET status = ? WHERE id = ?", models.WorkflowRunSuccessful, runID)
	code, body = f.call(t, http.MethodPost, "/api/v2/ansible/workflow-jobs/"+runID+"/actions/relaunch", "")
	if code != http.StatusCreated {
		t.Fatalf("workflow relaunch = %d, want 201 (%s)", code, body)
	}
	id := exactExtraVarsResource(t, body).ID
	wantExtraVarsJSONB(t, f.db, "ansible_workflow_jobs", id, extraVarsFirstNumber)
	var relaunched models.AnsibleJob
	if err := f.db.First(&relaunched, "workflow_job_id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	wantExtraVarsJSONB(t, f.db, "ansible_jobs", relaunched.ID.String(), extraVarsFirstNumber)
	wantSpelling(t, "relaunched workflow job", relaunched.ExtraVars, want)
}

type extraVarsWakeups struct {
	calls int
}

func (q *extraVarsWakeups) Client() *redis.Client {
	q.calls++
	return nil
}

func (q *extraVarsWakeups) Enqueue(context.Context, string, any) error {
	q.calls++
	return nil
}

func (*extraVarsWakeups) Close() error { return nil }

func TestExtraVarsExact_RejectsUnstorableWrites(t *testing.T) {
	queue := &extraVarsWakeups{}
	f := setupPromptsWithQueue(t, queue)
	f.prompts(t, "ask-variables-on-launch")
	f.exec(t, `UPDATE ansible_job_templates SET job_slice_count = 2 WHERE id = ?`, f.template)
	dbtest.InventoryHosts(t, f.db, f.inventory, 2)
	wf := f.workflow(t, true)
	var node models.AnsibleWorkflowNode
	if err := f.db.First(&node, "workflow_id = ?", wf.ID).Error; err != nil {
		t.Fatal(err)
	}
	workflowPath := "/api/v2/ansible/workflows/" + wf.ID.String()
	templatePath := "/api/v2/ansible/job-templates/" + f.template.String()
	orgPath := "/api/v2/organizations/" + f.orgName + "/ansible"
	jobRefs := map[string]string{"playbook": f.playbook, "inventory": f.inventory.String()}
	templateRefs := map[string]string{"project": f.projectID.String(), "playbook": f.playbook, "inventory": f.inventory.String()}

	// Capturing the whole row includes updated_at as well as the extra vars and the adjacent edit.
	storedState := func(t *testing.T) string {
		t.Helper()
		var state string
		err := f.db.Raw(`SELECT jsonb_build_array(
			(SELECT count(*) FROM ansible_job_templates WHERE project_id = @project),
			(SELECT count(*) FROM ansible_jobs WHERE project_id = @project),
			(SELECT count(*) FROM work_items WHERE organization_id = @org),
			(SELECT count(*) FROM ansible_workflows WHERE organization_id = @org),
			(SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = @workflow),
			(SELECT count(*) FROM ansible_workflow_jobs WHERE workflow_id = @workflow),
			(SELECT COALESCE(sum(jsonb_array_length(launched_job_ids)), 0) FROM ansible_workflow_node_jobs
			 WHERE workflow_job_id IN (SELECT id FROM ansible_workflow_jobs WHERE workflow_id = @workflow)),
			(SELECT to_jsonb(t) FROM ansible_job_templates t WHERE id = @template),
			(SELECT to_jsonb(w) FROM ansible_workflows w WHERE id = @workflow),
			(SELECT to_jsonb(n) FROM ansible_workflow_nodes n WHERE id = @node)
		)::text`, map[string]any{"project": f.projectID, "org": f.org, "template": f.template, "workflow": wf.ID, "node": node.ID}).Scan(&state).Error
		if err != nil {
			t.Fatal(err)
		}
		return state
	}

	for _, tc := range []struct {
		name, method, path, kind string
		attrs                    map[string]any
		refs                     map[string]string
		asString                 bool
		status                   int
		launch                   bool
	}{
		{"template create", http.MethodPost, orgPath + "/job-templates", "ansible-job-templates", map[string]any{"name": "extra-vars-template"}, templateRefs, false, http.StatusCreated, false},
		{"template update", http.MethodPatch, templatePath, "ansible-job-templates", map[string]any{"description": "extra vars edit"}, nil, false, http.StatusOK, false},
		{"workflow create", http.MethodPost, orgPath + "/workflows", "ansible-workflows", map[string]any{"name": "extra-vars-workflow"}, map[string]string{"project": f.projectID.String()}, true, http.StatusCreated, false},
		{"workflow update", http.MethodPatch, workflowPath, "ansible-workflows", map[string]any{"description": "extra vars edit"}, nil, true, http.StatusOK, false},
		{"node create", http.MethodPost, workflowPath + "/nodes", "ansible-workflow-nodes", map[string]any{"identifier": "extra-vars-node", "node-type": "approval"}, nil, true, http.StatusCreated, false},
		{"node update", http.MethodPatch, "/api/v2/ansible/workflow-nodes/" + node.ID.String(), "ansible-workflow-nodes", map[string]any{"position-x": 50}, nil, true, http.StatusOK, false},
		{"direct job", http.MethodPost, orgPath + "/jobs", "ansible-jobs", map[string]any{"name": "extra-vars-job"}, jobRefs, false, http.StatusCreated, true},
		{"ad hoc command", http.MethodPost, "/api/v2/ansible/inventories/" + f.ownInventory.String() + "/actions/run-command", "ansible-jobs", map[string]any{"module": "ping"}, nil, false, http.StatusCreated, true},
		{"two slices", http.MethodPost, templatePath + "/launch", "ansible-jobs", map[string]any{}, nil, false, http.StatusCreated, true},
		{"workflow launch", http.MethodPost, workflowPath + "/launch", "ansible-workflow-jobs", map[string]any{}, nil, false, http.StatusCreated, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send := func(vars string) (int, []byte) {
				if tc.asString {
					tc.attrs["extra-vars"] = vars
				} else {
					tc.attrs["extra-vars"] = json.RawMessage(vars)
				}
				return f.call(t, tc.method, tc.path, workflowDocument(t, tc.kind, tc.attrs, tc.refs))
			}
			before, wakeups := storedState(t), queue.calls
			code, body := send(`{"nested":{"values":[1e131072]}}`)
			if code != http.StatusUnprocessableEntity {
				t.Errorf("out-of-range extra-vars = %d, want 422 (%s)", code, body)
			} else {
				assertPointers(t, "out-of-range extra-vars", body, "/data/attributes/extra-vars")
				if got := answeredErrors(t, "out-of-range extra-vars", body)[0].Detail; !strings.Contains(got, "data.attributes.extra-vars") || !strings.Contains(got, "range") {
					t.Errorf("422 detail = %q, want the extra-vars field and range", got)
				}
			}
			code, body = send(`[]`)
			assertStatus(t, "non-object extra-vars", code, body, http.StatusBadRequest)
			if tc.asString {
				code, body = send(`{"nested":`)
			} else {
				code, body = f.call(t, tc.method, tc.path, `{"data":`)
			}
			assertStatus(t, "malformed JSON", code, body, http.StatusBadRequest)
			if got := storedState(t); got != before {
				t.Errorf("rejected writes changed database state: before %s, after %s", before, got)
			}
			if queue.calls != wakeups {
				t.Errorf("rejected writes reached dispatch %d times", queue.calls-wakeups)
			}
			code, body = send(`{"nested":{"values":[1e400]}}`)
			assertStatus(t, "storable control", code, body, tc.status)
			if tc.launch && queue.calls == wakeups {
				t.Error("the storable launch did not reach dispatch")
			}
		})
	}
}
