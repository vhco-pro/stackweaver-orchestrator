// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The save of a workflow's whole graph.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestWorkflowGraph

//go:build integration

package ansible

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// graphDocument is a workflow as it is read and sent back.
type graphDocument struct {
	Data struct {
		ID            string         `json:"id,omitempty"`
		Type          string         `json:"type"`
		Attributes    map[string]any `json:"attributes"`
		Relationships struct {
			Nodes struct {
				Data []*graphStep `json:"data"`
			} `json:"nodes"`
			Edges struct {
				Data []*graphLink `json:"data"`
			} `json:"edges"`
		} `json:"relationships"`
	} `json:"data"`
}

type graphStep struct {
	ID            string         `json:"id,omitempty"`
	LID           string         `json:"lid,omitempty"`
	Type          string         `json:"type"`
	Attributes    map[string]any `json:"attributes"`
	Relationships map[string]any `json:"relationships,omitempty"`
}

type graphLink struct {
	ID            string              `json:"id,omitempty"`
	Type          string              `json:"type"`
	Attributes    map[string]any      `json:"attributes"`
	Relationships map[string]graphRef `json:"relationships"`
}

type graphRef struct {
	Data map[string]string `json:"data"`
}

func (d *graphDocument) step(t *testing.T, identifier string) *graphStep {
	t.Helper()
	for _, step := range d.Data.Relationships.Nodes.Data {
		if step.Attributes["identifier"] == identifier {
			return step
		}
	}
	t.Fatalf("the workflow has no step %q", identifier)
	return nil
}

func (d *graphDocument) add(lid string, attrs map[string]any, names map[string]string) *graphStep {
	step := &graphStep{LID: lid, Type: "ansible-workflow-nodes", Attributes: attrs, Relationships: map[string]any{}}
	for name, id := range names {
		step.name(name, id)
	}
	d.Data.Relationships.Nodes.Data = append(d.Data.Relationships.Nodes.Data, step)
	return step
}

func (s *graphStep) name(relationship, id string) {
	s.Relationships[relationship] = map[string]any{"data": map[string]string{"id": id}}
}

func (s *graphStep) ref() graphRef {
	if s.LID != "" {
		return graphRef{map[string]string{"type": "ansible-workflow-nodes", "lid": s.LID}}
	}
	return graphRef{map[string]string{"type": "ansible-workflow-nodes", "id": s.ID}}
}

func (d *graphDocument) link(source, target *graphStep, condition string) *graphLink {
	link := &graphLink{
		Type: "ansible-workflow-edges", Attributes: map[string]any{"condition": condition},
		Relationships: map[string]graphRef{"source-node": source.ref(), "target-node": target.ref()},
	}
	d.Data.Relationships.Edges.Data = append(d.Data.Relationships.Edges.Data, link)
	return link
}

func (d *graphDocument) remove(step *graphStep) {
	rels := &d.Data.Relationships
	rels.Nodes.Data = slices.DeleteFunc(rels.Nodes.Data, func(s *graphStep) bool { return s == step })
	rels.Edges.Data = slices.DeleteFunc(rels.Edges.Data, func(l *graphLink) bool {
		return l.Relationships["source-node"].Data["id"] == step.ID || l.Relationships["target-node"].Data["id"] == step.ID
	})
}

func (d *graphDocument) encode(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func decodeGraph(t *testing.T, body []byte) *graphDocument {
	t.Helper()
	var doc graphDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the workflow: %v\n%s", err, body)
	}
	return &doc
}

func (f *workflowTemplateFixture) graphPath() string {
	return "/api/v2/ansible/workflows/" + f.workflow.String()
}

func (f *workflowTemplateFixture) readGraph(t *testing.T) *graphDocument {
	t.Helper()
	code, body := f.call(t, http.MethodGet, f.graphPath(), "")
	if code != http.StatusOK {
		t.Fatalf("reading the workflow = %d (%s)", code, body)
	}
	return decodeGraph(t, body)
}

func (f *workflowTemplateFixture) saveGraph(t *testing.T, doc *graphDocument) (int, []byte) {
	t.Helper()
	return f.call(t, http.MethodPut, f.graphPath()+"/graph", doc.encode(t))
}

func (f *workflowTemplateFixture) mustSaveGraph(t *testing.T, doc *graphDocument) *graphDocument {
	t.Helper()
	code, body := f.saveGraph(t, doc)
	if code != http.StatusOK {
		t.Fatalf("saving the workflow = %d (%s)", code, body)
	}
	return decodeGraph(t, body)
}

// graphRows is every stored column of the workflow's steps and links.
func graphRows(t *testing.T, db *gorm.DB, workflow uuid.UUID) string {
	t.Helper()
	var rows []string
	if err := db.Raw(`SELECT to_jsonb(n)::text FROM ansible_workflow_nodes n WHERE workflow_id = ?
		UNION ALL SELECT to_jsonb(e)::text FROM ansible_workflow_edges e WHERE workflow_id = ? ORDER BY 1`, workflow, workflow).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return strings.Join(rows, "\n")
}

// pointedErrors is the errors of an answer as "pointer: detail".
func pointedErrors(t *testing.T, body []byte) []string {
	t.Helper()
	var doc struct {
		Errors []struct {
			Detail string `json:"detail"`
			Source struct {
				Pointer string `json:"pointer"`
			} `json:"source"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decoding the refusal: %v\n%s", err, body)
	}
	out := make([]string, len(doc.Errors))
	for i, e := range doc.Errors {
		out[i] = e.Source.Pointer + ": " + e.Detail
	}
	return out
}

func (f *workflowTemplateFixture) inventorySource(t *testing.T) uuid.UUID {
	t.Helper()
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: f.ownInventory, Name: "graph-" + uuid.NewString()[:8], Type: models.InventorySourceTypeCustom, Enabled: true}
	if err := f.db.Create(source).Error; err != nil {
		t.Fatal(err)
	}
	return source.ID
}

func TestWorkflowGraph_Replace(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own := f.credentialUseFixture.template
	run := f.node(t, `{}`)
	source := f.inventorySource(t)

	doc := f.readGraph(t)
	gate, play := doc.step(t, "gate"), doc.step(t, "run")
	gateID := gate.ID
	repair := doc.add("repair", map[string]any{"node-type": "job_template", "identifier": "repair", "extra-vars": `{"b":1,  "a":"x"}`, "limit": "web", "all-parents-must-converge": true},
		map[string]string{"job-template": own.String()})
	sync := doc.add("sync", map[string]any{"node-type": "inventory_sync", "identifier": "sync"}, map[string]string{"inventory-source": source.String()})
	// The gate becomes another type and keeps its ID, and the step of the other template goes.
	gate.Attributes["node-type"], gate.Attributes["identifier"], gate.Attributes["position-x"] = "job_template", "patch", 120.5
	gate.Attributes["tags"] = "deploy"
	gate.Relationships = map[string]any{}
	gate.name("job-template", own.String())
	doc.remove(play)
	doc.link(gate, repair, "on_failure")
	doc.link(gate, sync, "")
	doc.link(gate, sync, "on_success") // the same link twice
	doc.link(repair, sync, "always")

	before := doc.Data.Attributes["graph-revision"]
	saved := f.mustSaveGraph(t, doc)
	if got := saved.Data.Attributes["graph-revision"]; got == before || got == "" {
		t.Errorf("the revision after the save is %v, before it was %v", got, before)
	}
	var names []string
	for _, step := range saved.Data.Relationships.Nodes.Data {
		names = append(names, step.Attributes["identifier"].(string))
	}
	if want := []string{"patch", "repair", "sync"}; !slices.Equal(names, want) {
		t.Errorf("the steps are %v, want %v in the order of the request", names, want)
	}
	patch := saved.step(t, "patch")
	if patch.ID != gateID || patch.Attributes["node-type"] != "job_template" || patch.Attributes["position-x"] != 120.5 || patch.Attributes["tags"] != "deploy" {
		t.Errorf("the kept step is %+v", patch)
	}
	if got := saved.step(t, "repair").Attributes; got["limit"] != "web" || got["all-parents-must-converge"] != true || got["extra-vars"] != `{"a": "x", "b": 1}` {
		t.Errorf("the new step is %+v", got)
	}
	if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ?", run); n != 0 {
		t.Error("a step that was left out is still stored")
	}
	byID := map[string]string{patch.ID: "patch", saved.step(t, "repair").ID: "repair", saved.step(t, "sync").ID: "sync"}
	var links []string
	for _, link := range saved.Data.Relationships.Edges.Data {
		links = append(links, fmt.Sprintf("%s %v %s", byID[link.Relationships["source-node"].Data["id"]], link.Attributes["condition"], byID[link.Relationships["target-node"].Data["id"]]))
	}
	slices.Sort(links)
	if want := []string{"patch on_failure repair", "patch on_success sync", "repair always sync"}; !slices.Equal(links, want) {
		t.Errorf("the links are %v, want %v", links, want)
	}

	t.Run("a step whose source is deleted says so", func(t *testing.T) {
		if _, marked := f.readGraph(t).step(t, "sync").Attributes["inventory-source-deleted"]; marked {
			t.Error("the source is called deleted while it exists")
		}
		f.exec(t, "DELETE FROM ansible_inventory_sources WHERE id = ?", source)
		if got := f.readGraph(t).step(t, "sync").Attributes["inventory-source-deleted"]; got != true {
			t.Errorf("inventory-source-deleted = %v, want true", got)
		}
	})
}

func TestWorkflowGraph_SentBackAsRead(t *testing.T) {
	f := setupWorkflowTemplate(t)
	node := f.node(t, `{"z":1,"a":{"c":2,"b":[1,2]}}`)
	nested := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeWorkflow, Identifier: "nested", NestedWorkflowID: &f.workflow}
	if err := f.db.Create(nested).Error; err != nil {
		t.Fatal(err)
	}
	gate := f.readGraph(t).step(t, "gate").ID
	f.exec(t, "UPDATE ansible_workflow_nodes SET extra_vars = 'null'::jsonb WHERE id = ?", gate)
	f.exec(t, `INSERT INTO ansible_workflow_edges (id, workflow_id, source_node_id, target_node_id, condition, created_at)
		SELECT gen_random_uuid(), workflow_id, source_node_id, target_node_id, condition, created_at FROM ansible_workflow_edges WHERE workflow_id = ?`, f.workflow)
	before := graphRows(t, f.db, f.workflow)

	code, read := f.call(t, http.MethodGet, f.graphPath(), "")
	assertStatus(t, "reading the workflow", code, read, http.StatusOK)
	code, body := f.call(t, http.MethodPut, f.graphPath()+"/graph", string(read))
	assertStatus(t, "sending back what was read", code, body, http.StatusOK)
	if string(body) != string(read) {
		t.Errorf("the answer is not what was read:\n%s\n%s", body, read)
	}
	doc := decodeGraph(t, read)
	doc.step(t, "run").Attributes["extra-vars"] = "{ \"a\": {\"b\": [1, 2], \"c\": 2},\n \"z\": 1 }"
	doc.step(t, "gate").Attributes["extra-vars"] = ""
	f.mustSaveGraph(t, doc)
	if after := graphRows(t, f.db, f.workflow); after != before {
		t.Errorf("rows were written:\n%s\nwant\n%s", after, before)
	}

	// Another step is changed: the one of the type the page does not know keeps its workflow.
	doc.step(t, "run").Attributes["position-y"] = 7
	f.mustSaveGraph(t, doc)
	if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ? AND nested_workflow_id = ?", nested.ID, f.workflow); n != 1 {
		t.Error("the nested step lost its workflow")
	}
	if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ? AND position_y = 7", node); n != 1 {
		t.Error("the changed step was not written")
	}
}

// Which of two parents hands on a name is decided by the order the steps were created in.
func TestWorkflowGraph_OrderOfNewSteps(t *testing.T) {
	f := setupWorkflowTemplate(t)
	for round := range 20 {
		doc := f.readGraph(t)
		doc.Data.Relationships.Nodes.Data, doc.Data.Relationships.Edges.Data = []*graphStep{}, []*graphLink{}
		for i := range 5 {
			doc.add(fmt.Sprint("n", i), map[string]any{"node-type": "approval", "identifier": fmt.Sprint("step ", i)}, nil)
		}
		for i, step := range f.mustSaveGraph(t, doc).Data.Relationships.Nodes.Data {
			if want := fmt.Sprint("step ", i); step.Attributes["identifier"] != want {
				t.Fatalf("round %d: step %d is %v, want %q", round, i, step.Attributes["identifier"], want)
			}
		}
	}
}

func TestWorkflowGraph_Refusals(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.node(t, `{}`)
	own := f.credentialUseFixture.template.String()
	elsewhere := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org, ProjectID: f.projectID, Name: "graph-" + uuid.NewString()[:8]}
	foreign := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: elsewhere.ID, NodeType: models.WorkflowNodeTypeApproval, Identifier: "foreign"}
	for _, row := range []any{elsewhere, foreign} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("workflow_id = ?", elsewhere.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", elsewhere.ID).Delete(&models.AnsibleWorkflow{})
	})
	const node, edge = "/data/relationships/nodes/data/", "/data/relationships/edges/data/"
	approval := func(name string) map[string]any {
		return map[string]any{"node-type": "approval", "identifier": name}
	}
	unknown := uuid.NewString()

	// The stored graph is "gate", step 0, followed by "run", step 1, through link 0.
	for _, tc := range []struct {
		name   string
		change func(d *graphDocument)
		code   int
		want   []string
	}{
		{"no revision", func(d *graphDocument) { delete(d.Data.Attributes, "graph-revision") }, 422, []string{"/data/attributes/graph-revision: graph-revision is required: read the workflow, and send back the one it has"}},
		{"no steps", func(d *graphDocument) { d.Data.Relationships.Nodes.Data = nil }, 422, []string{"/data/relationships/nodes: nodes is required: every step the workflow is to have, or an empty list for none"}},
		{"no links", func(d *graphDocument) { d.Data.Relationships.Edges.Data = nil }, 422, []string{"/data/relationships/edges: edges is required: every link the workflow is to have, or an empty list for none"}},
		{"another workflow's ID", func(d *graphDocument) { d.Data.ID = elsewhere.ID.String() }, 400, []string{": data.id must match the resource ID in the URL"}},
		{"a step of another type of resource", func(d *graphDocument) { d.step(t, "gate").Type = "ansible-workflows" }, 422, []string{node + "0/type: the type of a step must be ansible-workflow-nodes"}},
		{"a link of another type of resource", func(d *graphDocument) { d.Data.Relationships.Edges.Data[0].Type = "" }, 422, []string{edge + "0/type: the type of a link must be ansible-workflow-edges"}},
		{"a source mode", func(d *graphDocument) { d.step(t, "run").Attributes["source-mode"] = "fresh" }, 422, []string{node + "1/attributes/source-mode: " + nodeSourceModeDetail}},
		{"a step of another workflow", func(d *graphDocument) { d.step(t, "gate").ID = foreign.ID.String() }, 422, []string{
			node + `0/id: "` + foreign.ID.String() + `" is not a step of this workflow; give a new step a lid instead`,
			edge + "0/relationships/source-node: the link starts at a step that is not a step of this request",
		}},
		{"a step that does not exist", func(d *graphDocument) { d.step(t, "gate").ID = unknown }, 422, []string{
			node + `0/id: "` + unknown + `" is not a step of this workflow; give a new step a lid instead`,
			edge + "0/relationships/source-node: the link starts at a step that is not a step of this request",
		}},
		{"a step with both", func(d *graphDocument) { d.step(t, "gate").LID = "x" }, 422, []string{
			node + "0: a step has either id or lid: id for a stored step, lid for a new one",
			edge + "0/relationships/source-node: the link starts at a step that is not a step of this request",
		}},
		{"a step with neither", func(d *graphDocument) { d.add("", approval("x"), nil) }, 422, []string{node + "2: a step has either id or lid: id for a stored step, lid for a new one"}},
		{"one lid twice", func(d *graphDocument) { d.add("x", approval("x"), nil); d.add("x", approval("y"), nil) }, 422, []string{node + `3/lid: lid "x" is used more than once`}},
		{"one name twice", func(d *graphDocument) { d.add("x", approval("gate"), nil) }, 422, []string{node + `2/attributes/identifier: another step is named "gate" as well`}},
		{"no name", func(d *graphDocument) { d.step(t, "gate").Attributes["identifier"] = " " }, 422, []string{node + "0/attributes/identifier: identifier is required"}},
		{"a name with a null character", func(d *graphDocument) { d.step(t, "gate").Attributes["identifier"] = "a\x00b" }, 422, []string{node + "0/attributes/identifier: identifier holds a character the database cannot store"}},
		{"a circle", func(d *graphDocument) { d.link(d.step(t, "run"), d.step(t, "gate"), "always") }, 422, []string{`/data/relationships/edges: the links form a circle, whose steps would wait for each other for ever: "gate", "run"`}},
		{"a condition nobody knows", func(d *graphDocument) { d.Data.Relationships.Edges.Data[0].Attributes["condition"] = "maybe" }, 422, []string{edge + "0/attributes/condition: condition must be one of on_success, on_failure, always"}},
		{"a setting its type does not use", func(d *graphDocument) { d.step(t, "gate").Attributes["limit"] = "web" }, 422, []string{node + "0/attributes/limit: An approval step does not use limit"}},
		{"a time limit longer than a run can count", func(d *graphDocument) { d.step(t, "gate").Attributes["approval-timeout"] = 10_000_000_000 }, 422, []string{node + "0/attributes/approval-timeout: approval-timeout can be at most 2147483647 seconds"}},
		{"a template it does not use", func(d *graphDocument) { d.step(t, "gate").name("job-template", own) }, 422, []string{node + "0/relationships/job-template: An approval step does not use job-template"}},
		{"an ID that is none", func(d *graphDocument) { d.step(t, "run").name("job-template", "x") }, 422, []string{node + "1/relationships/job-template: Invalid job template ID"}},
		{"variables that are no object", func(d *graphDocument) { d.step(t, "run").Attributes["extra-vars"] = "[]" }, 422, []string{node + "1/attributes/extra-vars: extra-vars must be a JSON object"}},
		{"variables the database cannot hold", func(d *graphDocument) {
			d.step(t, "run").Attributes["extra-vars"] = `{"a":1e999999}`
			d.add("x", map[string]any{"node-type": "job_template", "identifier": "x", "extra-vars": `{"a":"\u0000"}`}, map[string]string{"job-template": own})
		}, 422, []string{
			node + "1/attributes/extra-vars: extra-vars holds a number or a character the database cannot store",
			node + "2/attributes/extra-vars: extra-vars holds a number or a character the database cannot store",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := graphRows(t, f.db, f.workflow)
			doc := f.readGraph(t)
			tc.change(doc)
			code, body := f.saveGraph(t, doc)
			assertStatus(t, tc.name, code, body, tc.code)
			if got := pointedErrors(t, body); !slices.Equal(got, tc.want) {
				t.Errorf("refusals:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			if after := graphRows(t, f.db, f.workflow); after != before {
				t.Error("the refused save changed the workflow")
			}
		})
	}
}

// graphEdit is one change, sent by a route for single steps and by the save of the whole graph.
type graphEdit struct {
	name     string
	existing bool // an edit of the stored step, and not a new step
	attrs    map[string]any
	names    map[string]string
}

func TestWorkflowGraph_Permissions(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own, sibling := f.credentialUseFixture.template.String(), f.template.String()
	ownSource, siblingSource, sharedSource := workflowSyncSources(t, f)
	stored := f.node(t, `{}`)
	job := func(attrs map[string]any) map[string]any {
		out := map[string]any{"node-type": "job_template"}
		for name, value := range attrs {
			out[name] = value
		}
		return out
	}
	sync := map[string]any{"node-type": "inventory_sync"}
	edits := []graphEdit{
		{name: "a step for the own template", attrs: job(nil), names: map[string]string{"job-template": own}},
		{name: "its connection variables", attrs: job(map[string]any{"extra-vars": connectionVars}), names: map[string]string{"job-template": own}},
		{name: "a step for the sibling's template", attrs: job(nil), names: map[string]string{"job-template": sibling}},
		{name: "plain variables for it", attrs: job(map[string]any{"extra-vars": plainVars}), names: map[string]string{"job-template": sibling}},
		{name: "connection variables for it", attrs: job(map[string]any{"extra-vars": connectionVars}), names: map[string]string{"job-template": sibling}},
		{name: "a limit it does not ask for", attrs: job(map[string]any{"limit": "web"}), names: map[string]string{"job-template": sibling}},
		{name: "another verbosity", attrs: job(map[string]any{"verbosity": 3}), names: map[string]string{"job-template": own}},
		{name: "another inventory", attrs: job(nil), names: map[string]string{"job-template": own, "inventory": f.sibInventory.String()}},
		{name: "another organization's inventory", attrs: job(nil), names: map[string]string{"job-template": own, "inventory": f.otherInventory}},
		{name: "a credential the template has not", attrs: job(nil), names: map[string]string{"job-template": own, "credential": f.ownCred.String()}},
		{name: "another organization's credential", attrs: job(nil), names: map[string]string{"job-template": own, "credential": f.otherSSH}},
		{name: "a template that does not exist", attrs: job(nil), names: map[string]string{"job-template": uuid.NewString()}},
		{name: "a sync of the own source", attrs: sync, names: map[string]string{"inventory-source": ownSource.String()}},
		{name: "a sync of the sibling's source", attrs: sync, names: map[string]string{"inventory-source": siblingSource.String()}},
		{name: "a sync of the organization's source", attrs: sync, names: map[string]string{"inventory-source": sharedSource.String()}},
		{name: "a sync of no source", attrs: sync, names: map[string]string{"inventory-source": uuid.NewString()}},
		{name: "moving the stored step", existing: true, attrs: map[string]any{"position-x": 40}},
		{name: "plain variables on it", existing: true, attrs: map[string]any{"extra-vars": plainVars}},
		{name: "connection variables on it", existing: true, attrs: map[string]any{"extra-vars": connectionVars}},
		{name: "a limit on it", existing: true, attrs: map[string]any{"limit": "web"}},
		{name: "a verbosity on it", existing: true, attrs: map[string]any{"verbosity": 2}},
		{name: "waiting for all on it", existing: true, attrs: map[string]any{"all-parents-must-converge": true}},
	}
	owner := f.readGraph(t)
	snapshot := graphRows(t, f.db, f.workflow)
	restore := func(t *testing.T) {
		t.Helper()
		f.exec(t, "DELETE FROM ansible_workflow_nodes WHERE workflow_id = ? AND identifier = 'edit'", f.workflow)
		f.exec(t, `UPDATE ansible_workflow_nodes SET position_x = 0, extra_vars = '{}', "limit" = '', verbosity = 0, all_parents_must_converge = false WHERE id = ?`, stored)
	}

	for _, caller := range []struct {
		name     string
		org      *models.TeamOrganizationAccess
		projects map[uuid.UUID]string
	}{
		{"admin of both projects", nil, map[uuid.UUID]string{f.projectID: "admin", f.sibling: "admin"}},
		{"admin of one project", nil, map[uuid.UUID]string{f.projectID: "admin"}},
		{"reader of the sibling project", nil, map[uuid.UUID]string{f.projectID: "admin", f.sibling: "read"}},
		{"may launch everywhere", &models.TeamOrganizationAccess{ManageAnsibleJobs: true}, map[uuid.UUID]string{f.projectID: "admin"}},
		{"writer of one project", nil, map[uuid.UUID]string{f.projectID: "write"}},
		{"reader of the workflow", nil, map[uuid.UUID]string{f.projectID: "read"}},
		{"admin of the sibling project only", nil, map[uuid.UUID]string{f.sibling: "admin"}},
		{"nothing", nil, nil},
	} {
		t.Run(caller.name, func(t *testing.T) {
			f.grant(t, caller.org, caller.projects)
			for _, edit := range edits {
				var single, whole int
				var singleBody, wholeBody []byte
				if edit.existing {
					single, singleBody = f.edit(t, stored, edit.attrs)
				} else {
					attrs := map[string]any{"identifier": "edit"}
					for name, value := range edit.attrs {
						attrs[name] = value
					}
					single, singleBody = f.call(t, http.MethodPost, f.graphPath()+"/nodes", neighbourDocument(t, "ansible-workflow-nodes", attrs, edit.names, nil))
				}
				restore(t)

				doc := decodeGraph(t, []byte(owner.encode(t)))
				step := doc.step(t, "run")
				if !edit.existing {
					step = doc.add("edit", map[string]any{"identifier": "edit"}, edit.names)
				}
				for name, value := range edit.attrs {
					step.Attributes[name] = value
				}
				whole, wholeBody = f.saveGraph(t, doc)
				changed := strings.Count(graphRows(t, f.db, f.workflow), "\n")
				restore(t)

				if single/100 == 2 {
					if whole != http.StatusOK {
						t.Errorf("%s: the single route answers %d, the whole graph %d (%s)", edit.name, single, whole, wholeBody)
					}
					continue
				}
				if whole != single {
					t.Errorf("%s: the single route answers %d (%s), the whole graph %d (%s)", edit.name, single, singleBody, whole, wholeBody)
					continue
				}
				detail := func(body []byte) string {
					_, sentence, _ := strings.Cut(pointedErrors(t, body)[0], ": ")
					return sentence
				}
				if got, want := detail(wholeBody), detail(singleBody); got != want {
					t.Errorf("%s: the whole graph is refused with %q, the single route with %q", edit.name, got, want)
				}
				if changed != strings.Count(snapshot, "\n") {
					t.Errorf("%s: the refused save stored something", edit.name)
				}
			}
		})
	}

	t.Run("the read says what the caller may do", func(t *testing.T) {
		for _, tc := range []struct {
			projects             map[uuid.UUID]string
			canUpdate, canLaunch bool
		}{
			{map[uuid.UUID]string{f.projectID: "admin"}, true, true},
			{map[uuid.UUID]string{f.projectID: "read", f.sibling: "admin"}, false, false},
		} {
			f.grant(t, nil, tc.projects)
			got, _ := f.readGraph(t).Data.Attributes["permissions"].(map[string]any)
			if got["can-update"] != tc.canUpdate || got["can-launch"] != tc.canLaunch {
				t.Errorf("with %v the permissions are %v, want %t and %t", tc.projects, got, tc.canUpdate, tc.canLaunch)
			}
		}
	})
}

// A step the caller could not add themselves does not stop them from editing the rest.
func TestWorkflowGraph_UnchangedStepsAreNotChecked(t *testing.T) {
	f := setupWorkflowTemplate(t)
	f.node(t, connectionVars) // of a project the caller has nothing in
	prompted := &models.AnsibleWorkflowNode{
		ID: uuid.New(), WorkflowID: f.workflow, NodeType: models.WorkflowNodeTypeJobTemplate, Identifier: "stopped asking",
		JobTemplateID: &f.credentialUseFixture.template, Limit: "web", Tags: "deploy", ExtraVars: []byte(`{}`),
	}
	if err := f.db.Create(prompted).Error; err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE ansible_job_templates SET ask_limit_on_launch = false, ask_tags_on_launch = false WHERE id = ?", f.credentialUseFixture.template)
	f.exec(t, `UPDATE ansible_workflow_nodes SET "limit" = 'old' WHERE workflow_id = ? AND identifier = 'gate'`, f.workflow)
	f.grant(t, nil, map[uuid.UUID]string{f.projectID: "admin"})

	doc := f.readGraph(t)
	doc.step(t, "gate").Attributes["approval-message"] = "Go on?"
	doc = f.mustSaveGraph(t, doc)
	for _, name := range []string{"run", "stopped asking"} {
		step := doc.step(t, name)
		step.Attributes["identifier"], step.Attributes["position-x"] = name+", renamed", 10
	}
	doc = f.mustSaveGraph(t, doc)

	before := graphRows(t, f.db, f.workflow)
	doc.step(t, "run, renamed").Attributes["verbosity"] = 1
	code, body := f.saveGraph(t, doc)
	assertStatus(t, "changing the step of the other project", code, body, http.StatusForbidden)
	doc = f.readGraph(t)
	doc.step(t, "stopped asking, renamed").Attributes["limit"] = "db"
	code, body = f.saveGraph(t, doc)
	assertStatus(t, "another limit for a template that stopped asking", code, body, http.StatusBadRequest)
	if got := pointedErrors(t, body); len(got) != 1 || !strings.HasSuffix(strings.Split(got[0], ": ")[0], "/attributes/limit") {
		t.Errorf("the refusals are %v, want one at the limit", got)
	}
	if graphRows(t, f.db, f.workflow) != before {
		t.Error("a refused save changed the workflow")
	}
	doc.step(t, "stopped asking, renamed").Attributes["limit"] = ""
	f.mustSaveGraph(t, doc)
}

func TestWorkflowGraph_Conflict(t *testing.T) {
	f := setupWorkflowTemplate(t)
	node := f.node(t, `{}`)
	gate := f.readGraph(t).step(t, "gate").ID
	for name, change := range map[string]func(){
		"a moved step": func() { f.exec(t, "UPDATE ansible_workflow_nodes SET position_x = position_x + 1 WHERE id = ?", node) },
		"other variables": func() {
			f.exec(t, `UPDATE ansible_workflow_nodes SET extra_vars = '{"a":1}' WHERE id = ?`, node)
		},
		"another message": func() {
			f.exec(t, "UPDATE ansible_workflow_nodes SET approval_message = 'x' WHERE id = ?", gate)
		},
		"a link of another kind": func() {
			f.exec(t, "UPDATE ansible_workflow_edges SET condition = 'always' WHERE workflow_id = ?", f.workflow)
		},
		"a deleted link": func() { f.exec(t, "DELETE FROM ansible_workflow_edges WHERE workflow_id = ?", f.workflow) },
		"a deleted step": func() {
			f.exec(t, "DELETE FROM ansible_workflow_edges WHERE workflow_id = ?", f.workflow)
			f.exec(t, "DELETE FROM ansible_workflow_nodes WHERE id = ?", node)
			f.exec(t, "DELETE FROM ansible_workflow_nodes WHERE workflow_id = ? AND identifier = 'run'", f.workflow)
		},
	} {
		if f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE id = ?", node) == 0 {
			node = f.node(t, `{}`)
		}
		if f.rows(t, "SELECT count(*) FROM ansible_workflow_edges WHERE workflow_id = ?", f.workflow) == 0 {
			f.exec(t, "INSERT INTO ansible_workflow_edges (workflow_id, source_node_id, target_node_id, condition) VALUES (?, ?, ?, 'on_success')", f.workflow, gate, node)
		}
		f.exec(t, "UPDATE ansible_workflow_edges SET condition = 'on_success' WHERE workflow_id = ?", f.workflow)
		f.exec(t, "UPDATE ansible_workflow_nodes SET extra_vars = '{}', approval_message = '' WHERE workflow_id = ?", f.workflow)
		doc := f.readGraph(t)
		change()
		before := graphRows(t, f.db, f.workflow)
		doc.add("new", map[string]any{"node-type": "approval", "identifier": "new"}, nil)
		code, body := f.saveGraph(t, doc)
		assertStatus(t, "a save after "+name, code, body, http.StatusConflict)
		if graphRows(t, f.db, f.workflow) != before {
			t.Errorf("the save after %s changed the workflow", name)
		}
	}
}

func TestWorkflowGraph_OneOfSimultaneousSaves(t *testing.T) {
	f := setupWorkflowTemplate(t)
	for round := range 20 {
		read := f.readGraph(t)
		codes := make([]int, 8)
		bodies := make([][]byte, 8)
		var saves sync.WaitGroup
		for i := range codes {
			doc := decodeGraph(t, []byte(read.encode(t)))
			doc.add("new", map[string]any{"node-type": "approval", "identifier": fmt.Sprintf("%d-%d", round, i)}, nil)
			request := doc.encode(t)
			saves.Go(func() { codes[i], bodies[i] = f.call(t, http.MethodPut, f.graphPath()+"/graph", request) })
		}
		saves.Wait()
		stored := 0
		for i, code := range codes {
			switch code {
			case http.StatusOK:
				stored++
			case http.StatusConflict:
			default:
				t.Errorf("round %d: a save answers %d (%s)", round, code, bodies[i])
			}
		}
		if n := f.rows(t, "SELECT count(*) FROM ansible_workflow_nodes WHERE workflow_id = ? AND identifier LIKE ?", f.workflow, fmt.Sprintf("%d-%%", round)); stored != 1 || n != 1 {
			t.Fatalf("round %d: %d saves were accepted and %d steps stored, want one of each", round, stored, n)
		}
	}
}

// What the step names and the workflow are looked at again once the save holds the lock.
func TestWorkflowGraph_ChangedWhileChecked(t *testing.T) {
	f := setupWorkflowTemplate(t)
	repo := repository.NewAnsibleWorkflowRepository(f.db)
	source := f.inventorySource(t)
	before := graphRows(t, f.db, f.workflow)
	node := models.AnsibleWorkflowNode{ID: uuid.New(), NodeType: models.WorkflowNodeTypeInventorySync, Identifier: "sync", InventorySourceID: &source}
	change := repository.WorkflowGraphChange{CreatedNodes: []models.AnsibleWorkflowNode{node}}
	unchanged := func(repository.LockedWorkflowGraph) error {
		return nil
	}

	f.exec(t, "DELETE FROM ansible_inventory_sources WHERE id = ?", source)
	_, err := repo.ReplaceGraph(t.Context(), f.workflow, change, change.CreatedNodes, unchanged)
	if !errors.Is(err, repository.ErrWorkflowReferentGone) {
		t.Errorf("a source deleted after the check: %v, want %v", err, repository.ErrWorkflowReferentGone)
	}
	if _, err := repo.ReplaceGraph(t.Context(), uuid.New(), change, nil, unchanged); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("a deleted workflow: %v, want %v", err, gorm.ErrRecordNotFound)
	}
	if graphRows(t, f.db, f.workflow) != before {
		t.Error("a refused save changed the workflow")
	}

	// The workflow's own limit and variables reach its steps, so a change of them stops the save too.
	doc := f.readGraph(t)
	doc.add("new", map[string]any{"node-type": "approval", "identifier": "new"}, nil)
	request := doc.encode(t)
	holder := holdRow(t, f.db, "ansible_workflows", f.workflow, `"limit" = ?`, "db")
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.call(t, http.MethodPut, f.graphPath()+"/graph", request) })
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a save behind another limit of the workflow", code, body, http.StatusConflict)
}

// A job template that changes while the save is on its way is looked at again once the save holds the lock.
func TestWorkflowGraph_TemplateChangedWhileChecked(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own := f.credentialUseFixture.template
	var template models.AnsibleJobTemplate
	if err := f.db.First(&template, "id = ?", own).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.exec(t, "UPDATE ansible_job_templates SET inventory_id = ? WHERE id = ?", template.InventoryID, own)
	})
	f.grant(t, &models.TeamOrganizationAccess{ReadAnsibleInventories: true}, map[uuid.UUID]string{f.projectID: "admin"}) // the step names an organization-wide inventory
	doc := f.readGraph(t)
	doc.add("new", map[string]any{"node-type": "job_template", "identifier": "new"}, map[string]string{"job-template": own.String(), "inventory": template.InventoryID.String()})
	request := doc.encode(t)
	before := graphRows(t, f.db, f.workflow)
	holder := holdRow(t, f.db, "ansible_job_templates", own, "updated_at = now(), inventory_id = ?", f.sibInventory)
	var code int
	var body []byte
	done := inBackground(func() { code, body = f.call(t, http.MethodPut, f.graphPath()+"/graph", request) })
	holder.commitBehind(t, f.db, done)
	assertStatus(t, "a save behind another inventory of the template", code, body, http.StatusConflict)
	if graphRows(t, f.db, f.workflow) != before {
		t.Error("the refused save changed the workflow")
	}
	code, body = f.call(t, http.MethodPut, f.graphPath()+"/graph", request)
	assertStatus(t, "the same save again", code, body, http.StatusBadRequest)
}

// A workflow cannot change a template's inventory, so a step that no launch would accept is refused.
func TestWorkflowGraph_InventoryOfTheWorkflow(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own := f.credentialUseFixture.template.String()
	stored := f.node(t, `{}`)
	f.exec(t, "UPDATE ansible_workflows SET inventory_id = ? WHERE id = ?", f.sibInventory, f.workflow)
	doc := f.readGraph(t)
	doc.add("new", map[string]any{"node-type": "job_template", "identifier": "new"}, map[string]string{"job-template": own})
	code, body := f.saveGraph(t, doc)
	assertStatus(t, "a step with another inventory than the workflow's", code, body, http.StatusBadRequest)
	want := `/data/relationships/nodes/data/2/relationships/job-template: the workflow names another inventory than the job template of node "new", and a workflow cannot change a template's inventory; use a job template with that inventory`
	if got := pointedErrors(t, body); !slices.Equal(got, []string{want}) {
		t.Errorf("refusals = %q, want %q", got, want)
	}

	// A stored one does not stop another change.
	doc = f.readGraph(t)
	for _, step := range doc.Data.Relationships.Nodes.Data {
		if step.ID == stored.String() {
			step.Attributes["identifier"] = "renamed"
		}
	}
	f.mustSaveGraph(t, doc)
}

// A save that was stored is answered as one: nothing is read after the transaction that could fail.
func TestWorkflowGraph_AnswersFromTheTransaction(t *testing.T) {
	f := setupWorkflowTemplate(t)
	doc := f.readGraph(t)
	doc.add("new", map[string]any{"node-type": "approval", "identifier": "new"}, nil)
	var written atomic.Bool
	created := f.db.Callback().Create().After("gorm:create")
	if err := created.Register("test:written", func(tx *gorm.DB) {
		if tx.Statement.Table == "ansible_workflow_nodes" {
			written.Store(true)
		}
	}); err != nil {
		t.Fatal(err)
	}
	read := f.db.Callback().Query().Before("gorm:query")
	if err := read.Register("test:fail", func(tx *gorm.DB) {
		if _, inside := tx.Statement.ConnPool.(gorm.TxCommitter); written.Load() && !inside {
			_ = tx.AddError(errors.New("the database is gone"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.db.Callback().Create().Remove("test:written")
		_ = f.db.Callback().Query().Remove("test:fail")
	})
	code, body := f.saveGraph(t, doc)
	assertStatus(t, "a save whose transaction was committed", code, body, http.StatusOK)
	if !written.Load() {
		t.Fatal("the save wrote no step")
	}
	written.Store(false)
	if got, want := decodeGraph(t, body).encode(t), f.readGraph(t).encode(t); got != want {
		t.Errorf("the answer is\n%s\nand the workflow reads\n%s", got, want)
	}
}

// A failure of any statement leaves everything as it was.
func TestWorkflowGraph_AllOrNothing(t *testing.T) {
	f := setupWorkflowTemplate(t)
	repo := repository.NewAnsibleWorkflowRepository(f.db)
	run := f.node(t, `{}`)
	doc := f.readGraph(t)
	gate := uuid.MustParse(doc.step(t, "gate").ID)
	edge := uuid.MustParse(doc.Data.Relationships.Edges.Data[0].ID)
	before := graphRows(t, f.db, f.workflow)
	approval := func(id uuid.UUID) models.AnsibleWorkflowNode {
		return models.AnsibleWorkflowNode{ID: id, NodeType: models.WorkflowNodeTypeApproval, Identifier: "x", ExtraVars: []byte(`{}`)}
	}
	fresh := uuid.New()
	for name, change := range map[string]repository.WorkflowGraphChange{
		"deleting a step that links still join": {DeletedNodes: []uuid.UUID{run}, CreatedEdges: []models.AnsibleWorkflowEdge{{ID: uuid.New(), SourceNodeID: gate, TargetNodeID: run}}, DeletedEdges: []uuid.UUID{edge}},
		"an update of a step that is gone":      {DeletedEdges: []uuid.UUID{edge}, DeletedNodes: []uuid.UUID{run}, UpdatedNodes: []models.AnsibleWorkflowNode{approval(run)}},
		"a step that exists":                    {DeletedEdges: []uuid.UUID{edge}, DeletedNodes: []uuid.UUID{run}, UpdatedNodes: []models.AnsibleWorkflowNode{approval(gate)}, CreatedNodes: []models.AnsibleWorkflowNode{approval(gate)}},
		"a link the database cannot store": {
			DeletedEdges: []uuid.UUID{edge}, DeletedNodes: []uuid.UUID{run}, UpdatedNodes: []models.AnsibleWorkflowNode{approval(gate)}, CreatedNodes: []models.AnsibleWorkflowNode{approval(fresh)},
			CreatedEdges: []models.AnsibleWorkflowEdge{{ID: uuid.New(), SourceNodeID: gate, TargetNodeID: fresh, Condition: models.WorkflowEdgeCondition(strings.Repeat("x", 30))}},
		},
	} {
		_, err := repo.ReplaceGraph(t.Context(), f.workflow, change, nil, func(repository.LockedWorkflowGraph) error {
			return nil
		})
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
		if graphRows(t, f.db, f.workflow) != before {
			t.Fatalf("%s left a part of the save stored", name)
		}
	}
	// A step of another workflow is out of reach, also when the change names it.
	other := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: f.org, ProjectID: f.projectID, Name: "graph-" + uuid.NewString()[:8]}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.AnsibleWorkflow{}) })
	accept := func(repository.LockedWorkflowGraph) error {
		return nil
	}
	_, _ = repo.ReplaceGraph(t.Context(), other.ID, repository.WorkflowGraphChange{UpdatedNodes: []models.AnsibleWorkflowNode{approval(gate)}}, nil, accept)
	_, _ = repo.ReplaceGraph(t.Context(), other.ID, repository.WorkflowGraphChange{DeletedEdges: []uuid.UUID{edge}, DeletedNodes: []uuid.UUID{gate, run}}, nil, accept)
	if graphRows(t, f.db, f.workflow) != before {
		t.Error("a save of one workflow changed the steps of another")
	}
}

func TestWorkflowGraph_Size(t *testing.T) {
	f := setupWorkflowTemplate(t)
	own := f.credentialUseFixture.template.String()
	doc := f.readGraph(t)
	doc.Data.Relationships.Nodes.Data, doc.Data.Relationships.Edges.Data = []*graphStep{}, []*graphLink{}
	var steps []*graphStep
	for i := range 500 {
		steps = append(steps, doc.add(fmt.Sprint(i), map[string]any{"node-type": "job_template", "identifier": fmt.Sprint("step ", i), "extra-vars": fmt.Sprintf(`{"n":%d}`, i)}, map[string]string{"job-template": own}))
	}
	for distance := 1; len(doc.Data.Relationships.Edges.Data) < 2000; distance++ {
		for i := 0; i+distance < len(steps) && len(doc.Data.Relationships.Edges.Data) < 2000; i++ {
			doc.link(steps[i], steps[i+distance], "on_success")
		}
	}
	began := time.Now()
	saved := f.mustSaveGraph(t, doc)
	t.Logf("the first save of 500 steps and 2000 links took %s", time.Since(began))
	if nodes, edges := len(saved.Data.Relationships.Nodes.Data), len(saved.Data.Relationships.Edges.Data); nodes != 500 || edges != 2000 {
		t.Fatalf("%d steps and %d links are stored, want 500 and 2000", nodes, edges)
	}
	f.mustSaveGraph(t, saved)

	last := saved.add("last", map[string]any{"node-type": "approval", "identifier": "last"}, nil)
	code, body := f.saveGraph(t, saved)
	assertStatus(t, "501 steps", code, body, http.StatusUnprocessableEntity)
	saved.remove(last)
	saved.link(saved.Data.Relationships.Nodes.Data[0], saved.Data.Relationships.Nodes.Data[499], "always")
	code, body = f.saveGraph(t, saved)
	assertStatus(t, "2001 links", code, body, http.StatusUnprocessableEntity)

	// Single requests can take it further, and it can still be made smaller.
	f.exec(t, `INSERT INTO ansible_workflow_nodes (workflow_id, node_type, identifier, extra_vars)
		SELECT ?, 'approval', 'extra ' || n, '{}' FROM generate_series(1, 10) n`, f.workflow)
	doc = f.readGraph(t)
	doc.remove(doc.step(t, "extra 1"))
	if got := len(f.mustSaveGraph(t, doc).Data.Relationships.Nodes.Data); got != 509 {
		t.Errorf("%d steps are stored, want 509", got)
	}
}

// A run keeps the steps and links it was launched with.
func TestWorkflowGraph_RunsKeepTheirs(t *testing.T) {
	f := setupRunControl(t)
	workflow := f.newWorkflow(t)
	f.newEdge(t, workflow, f.approvalNode(t, workflow, "gate"), f.templateNode(t, workflow, "play", "web"))
	waiting := f.launch(t, workflow)
	queued := f.launch(t, workflow)
	if got := f.runStatus(t, queued); got != models.WorkflowRunPending {
		t.Fatalf("the second run is %q, want it queued", got)
	}

	doc := decodeGraph(t, f.call(t, f.admin, http.MethodGet, "/ansible/workflows/"+workflow, "", http.StatusOK))
	doc.Data.Relationships.Nodes.Data, doc.Data.Relationships.Edges.Data = []*graphStep{}, []*graphLink{}
	first := doc.add("a", map[string]any{"node-type": "approval", "identifier": "new gate"}, nil)
	doc.link(first, doc.add("b", map[string]any{"node-type": "approval", "identifier": "second gate"}, nil), "on_success")
	f.call(t, f.admin, http.MethodPut, "/ansible/workflows/"+workflow+"/graph", doc.encode(t), http.StatusOK)

	for _, run := range []string{waiting, queued} {
		f.approve(t, run, "gate")
		jobs := f.jobsOf(t, run)
		if len(jobs) != 1 || jobs[0].Limit != "web" {
			t.Fatalf("the run started %d jobs, want the one it was launched with", len(jobs))
		}
		f.succeed(t, jobs[0].ID)
		if got := f.runStatus(t, run); got != string(models.AnsibleJobStatusSuccessful) {
			t.Errorf("the run is %q, want it successful", got)
		}
	}
	_, steps := f.readRun(t, f.admin, f.launch(t, workflow))
	if len(steps) != 2 || steps["new gate"].ID == "" || steps["second gate"].ID == "" {
		t.Errorf("the next launch has the steps %v, want the new ones", steps)
	}
}
