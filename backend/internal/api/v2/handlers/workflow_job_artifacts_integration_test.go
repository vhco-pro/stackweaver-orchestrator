// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Who reads what of the values one workflow node's job hands to another's (#1629, D3): a reader of the
// workflow the names, a reader of the receiving job its plain values, and only that job's own token the
// secret ones; a job of another project is given none of them.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestWorkflowJob_ArtifactNames|TestWorkflowArtifacts_'

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/datatypes"
)

// workflowReaders is a workflow in a project of its own whose nodes run templates of two others, P1
// (project A of the fixture) and P2. workflowReader reads the workflow and no job; ofP1 and ofP2 read and
// execute in their project, and ofP2 reads the workflow as well.
type workflowReaders struct {
	*jobVariablesRun
	workflows, p2              uuid.UUID
	workflowReader, ofP1, ofP2 uuid.UUID
	foreign                    *models.AnsibleJobTemplate // of P2
}

func newWorkflowReaders(t *testing.T) *workflowReaders {
	t.Helper()
	f := &workflowReaders{jobVariablesRun: setupJobVariablesRun(t)}
	f.workflowRoutes()
	f.workflows, f.p2 = f.project(t, "workflows-"), f.project(t, "p2-")
	playbook := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached, cachedAt: f.playbook.CachedAt, commit: deployCommit, size: 4})
	f.set(t, playbook, playbook.ID, map[string]any{"project_id": f.p2})
	f.publishFixtureSnapshot(t, playbook, nil, []byte("site"))
	template := *f.template
	template.ID, template.ProjectID, template.PlaybookID, template.Name = uuid.New(), f.p2, playbook.ID, "foreign"
	f.foreign = &template
	f.create(t, f.foreign, func() { f.db.Unscoped().Delete(&models.AnsibleJobTemplate{}, "id = ?", template.ID) })
	t.Cleanup(func() { f.db.Where("project_id = ?", f.p2).Delete(&models.AnsibleJob{}) })
	f.workflowReader = f.reader(t, map[uuid.UUID]string{f.workflows: "read"})
	f.ofP1 = f.reader(t, map[uuid.UUID]string{f.projectA: "write"})
	f.ofP2 = f.reader(t, map[uuid.UUID]string{f.p2: "write", f.workflows: "read"})
	return f
}

func (f *workflowReaders) project(t *testing.T, prefix string) uuid.UUID {
	t.Helper()
	p := &models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: prefix + uuid.NewString()[:8]}
	f.create(t, p, func() { f.db.Where("id = ?", p.ID).Delete(&models.Project{}) })
	return p.ID
}

// reader is a member of the organization whose one team has access to projects.
func (f *workflowReaders) reader(t *testing.T, access map[uuid.UUID]string) uuid.UUID {
	t.Helper()
	user := f.orgUser(t, "reader-")
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "readers-" + uuid.NewString()[:8]}
	f.create(t, team, func() { f.db.Where("id = ?", team.ID).Delete(&models.Team{}) })
	for project, level := range access {
		f.create(t, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: project, Access: &level}, func() {
			f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{})
		})
	}
	f.join(t, team.ID, user)
	return user
}

// chain launches a workflow whose nodes run templates one after the other, each named by its place.
func (f *workflowReaders) chain(t *testing.T, templates ...*models.AnsibleJobTemplate) uuid.UUID {
	t.Helper()
	return f.chainWith(t, nil, nil, templates...)
}

// chainWith is chain with the variables of its last node and those the workflow is launched with.
func (f *workflowReaders) chainWith(t *testing.T, last, launch map[string]any, templates ...*models.AnsibleJobTemplate) uuid.UUID {
	t.Helper()
	wf := &models.AnsibleWorkflow{
		ID: uuid.New(), OrganizationID: f.orgA, ProjectID: f.workflows, Name: "chain-" + uuid.NewString()[:8], AllowSimultaneous: true, AskVariablesOnLaunch: true,
	}
	f.create(t, wf, func() {
		runs := f.db.Model(&models.AnsibleWorkflowJob{}).Select("id").Where("workflow_id = ?", wf.ID)
		f.db.Where("workflow_job_id IN (?)", runs).Delete(&models.AnsibleWorkflowNodeJob{})
		f.db.Where("workflow_id = ?", wf.ID).Delete(&models.AnsibleWorkflowJob{})
		f.db.Where("workflow_id = ?", wf.ID).Delete(&models.AnsibleWorkflowEdge{})
		f.db.Where("workflow_id = ?", wf.ID).Delete(&models.AnsibleWorkflowNode{})
		f.db.Where("id = ?", wf.ID).Delete(&models.AnsibleWorkflow{})
	})
	var before uuid.UUID
	for i, template := range templates {
		node := &models.AnsibleWorkflowNode{
			ID: uuid.New(), WorkflowID: wf.ID, NodeType: models.WorkflowNodeTypeJobTemplate, JobTemplateID: &template.ID, Identifier: string(rune('1' + i)),
		}
		if i == len(templates)-1 && last != nil {
			node.ExtraVars = datatypes.JSON(jsonText(t, last))
		}
		f.create(t, node, func() {})
		if i > 0 {
			f.create(t, &models.AnsibleWorkflowEdge{ID: uuid.New(), WorkflowID: wf.ID, SourceNodeID: before, TargetNodeID: node.ID, Condition: models.WorkflowEdgeOnSuccess}, func() {})
		}
		before = node.ID
	}
	run, err := f.engine.LaunchWorkflow(t.Context(), wf.ID, &f.ada, launch, nil)
	if err != nil {
		t.Fatal(err)
	}
	return run.ID
}

// runNode runs the job of the run's node that has not ended, publishes artifacts, "" for nothing, and
// starts the next node. It returns the job and the variables its launcher was handed.
func (f *workflowReaders) runNode(t *testing.T, run uuid.UUID, artifacts string) (uuid.UUID, handout) {
	t.Helper()
	id := f.job(t, "workflow_job_id = ? AND status = 'pending'", run).ID
	key := "job-" + id.String()
	f.startClaimed(t, id, "a1", key)
	handed := f.artifacts(t, id, key)
	members := map[string]any{}
	if artifacts != "" {
		members["artifacts"] = json.RawMessage(artifacts)
	}
	if rec := f.complete(t, id, key, members); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	f.engine.ProcessRunningWorkflows(t.Context())
	return id, handed
}

// read is a resource as user reads it.
func (f *workflowReaders) read(t *testing.T, path string, user uuid.UUID, want int) string {
	t.Helper()
	rec := authzRequest(t, f.api, http.MethodGet, path, user, nil)
	if rec.Code != want {
		t.Fatalf("%s = %d, want %d (%s)", path, rec.Code, want, rec.Body)
	}
	return rec.Body.String()
}

// nodeNames is what a workflow run's response says about the values its nodes were handed.
type nodeNames struct {
	Received json.RawMessage `json:"received-artifact-names"`
	Withheld json.RawMessage `json:"withheld-artifact-names"`
	Hidden   json.RawMessage `json:"hidden-artifact-count"`
}

// wantNodeNames asserts the members of each node of a run, by the node's name.
func wantNodeNames(t *testing.T, response string, want map[string][3]string) {
	t.Helper()
	var doc struct {
		Included []struct {
			Attributes struct {
				Identifier string `json:"identifier"`
				nodeNames
			} `json:"attributes"`
		} `json:"included"`
	}
	if err := json.Unmarshal([]byte(response), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string][3]string{}
	for _, node := range doc.Included {
		a := node.Attributes
		got[a.Identifier] = [3]string{string(a.Received), string(a.Withheld), string(a.Hidden)}
	}
	if !maps.Equal(got, want) {
		t.Errorf("the nodes received, were refused and hide\n%v\nwant\n%v", got, want)
	}
}

const secretArtifact, plainArtifact = "s3cr3t-marker", "pl4in-marker"

// wantNoneOf asserts that a response holds none of texts.
func wantNoneOf(t *testing.T, what, response string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(response, text) {
			t.Errorf("%s holds %q: %s", what, text, response)
		}
	}
}

// ownVariables are the variables a job was handed besides the ones that describe it.
func (h handout) ownVariables() map[string]any {
	own := maps.Clone(h.ExtraVars)
	maps.DeleteFunc(own, func(name string, _ any) bool {
		return strings.HasPrefix(name, "awx_") || strings.HasPrefix(name, "tower_") || strings.HasPrefix(name, "stackweaver_")
	})
	return own
}

func TestWorkflowJob_ArtifactNames(t *testing.T) {
	f := newWorkflowReaders(t)
	run := f.chain(t, f.template, f.template, f.template)
	f.runNode(t, run, `{"_ansible_no_log":true,"secret_name":"`+secretArtifact+`"}`)
	f.runNode(t, run, `{"build":"`+plainArtifact+`","ansible_user":"root"}`)
	last, handed := f.runNode(t, run, "")

	path := "/ansible/workflow-jobs/" + run.String()
	response := f.read(t, path, f.workflowReader, http.StatusOK)
	wantNodeNames(t, response, map[string][3]string{
		"1": {`[]`, `[]`, `0`},
		"2": {`[]`, `[]`, `1`},
		"3": {`["build"]`, `[{"name":"ansible_user","reason":"launch-rule"}]`, `1`},
	})
	wantNoneOf(t, "the workflow run", response, secretArtifact, plainArtifact, "secret_name")
	job := "/ansible/jobs/" + last.String()
	f.read(t, job, f.workflowReader, http.StatusForbidden)

	received := f.read(t, job, f.ofP1, http.StatusOK)
	var doc struct {
		Data struct {
			Attributes struct {
				ExtraVars map[string]any `json:"extra-vars"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(received), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Data.Attributes.ExtraVars["build"]; got != plainArtifact {
		t.Errorf("the receiving job shows build as %v, want %s", got, plainArtifact)
	}
	wantNoneOf(t, "the receiving job", received, secretArtifact)

	if want := map[string]any{"build": plainArtifact, "secret_name": secretArtifact}; !maps.Equal(handed.ownVariables(), want) {
		t.Errorf("the play is handed %v, want %v", handed.ownVariables(), want)
	}
	if !slices.Equal(handed.SecretExtraVars, []string{"secret_name"}) {
		t.Errorf("the sensitive variables are %v, want secret_name alone", handed.SecretExtraVars)
	}
}

// runnerServer serves the runner's routes to an executor's client, which names its key as its token.
func (f *jobVariablesRun) runnerServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-Key", strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.runner.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// executorHandout starts a job and reads its artifacts with the executor's own client and the job's token.
func (f *jobVariablesRun) executorHandout(t *testing.T, server string, id uuid.UUID) runnercontract.AnsibleArtifacts {
	t.Helper()
	f.startClaimed(t, id, "a1", "job-"+id.String())
	var handed runnercontract.AnsibleArtifacts
	client := executor.NewClient(server, "job-"+id.String(), f.runnerA1.ID.String())
	if err := client.Artifacts(t.Context(), id.String(), &handed, func() int { return handed.ContractVersion }); err != nil {
		t.Fatal(err)
	}
	return handed
}

// TestWorkflowArtifacts_HandoutPrecedence reads the same for a name that the step, an artifact and the
// workflow run set: the later of them wins, with its own sensitivity.
func TestWorkflowArtifacts_HandoutPrecedence(t *testing.T) {
	f := newWorkflowReaders(t)
	server := f.runnerServer(t)
	const secret = `"_ansible_no_log":true,`
	for name, tc := range map[string]struct {
		node, run map[string]any
		published string
		want      string
		sensitive []string
	}{
		"the run over a secret artifact":            {nil, map[string]any{"n": "run"}, `{` + secret + `"n":"artifact"}`, "run", nil},
		"the run over an artifact and the step":     {map[string]any{"n": "node"}, map[string]any{"n": "run"}, `{"n":"artifact"}`, "run", nil},
		"an artifact over the step":                 {map[string]any{"n": "node"}, nil, `{"n":"artifact"}`, "artifact", nil},
		"a secret artifact over the step":           {map[string]any{"n": "node"}, nil, `{` + secret + `"n":"artifact"}`, "artifact", []string{"n"}},
		"the run over an artifact":                  {nil, map[string]any{"n": "run"}, `{"n":"artifact"}`, "run", nil},
		"the run over the step":                     {map[string]any{"n": "node"}, map[string]any{"n": "run"}, "", "run", nil},
		"an artifact alone":                         {nil, nil, `{"n":"artifact"}`, "artifact", nil},
		"a secret artifact alone":                   {nil, nil, `{` + secret + `"n":"artifact"}`, "artifact", []string{"n"}},
		"the run alone":                             {nil, map[string]any{"n": "run"}, "", "run", nil},
		"the step alone":                            {map[string]any{"n": "node"}, nil, "", "node", nil},
		"the run over a secret artifact and a step": {map[string]any{"n": "node"}, map[string]any{"n": "run"}, `{` + secret + `"n":"artifact"}`, "run", nil},
	} {
		t.Run(name, func(t *testing.T) {
			run := f.chainWith(t, tc.node, tc.run, f.template, f.template)
			f.runNode(t, run, tc.published)
			handed := f.executorHandout(t, server, f.job(t, "workflow_job_id = ? AND status = 'pending'", run).ID)
			if got := (handout{ExtraVars: handed.ExtraVars}).ownVariables(); !maps.Equal(got, map[string]any{"n": tc.want}) {
				t.Errorf("the executor is handed %v, want n as %q", got, tc.want)
			}
			if !slices.Equal(handed.SecretExtraVars, tc.sensitive) {
				t.Errorf("the sensitive variables are %v, want %v", handed.SecretExtraVars, tc.sensitive)
			}
		})
	}
}

// TestWorkflowArtifacts_Handout is what the executor's own client reads with the job's token: what outranks
// a published value wins there, and a name or a value that a launch may not send is not in it.
func TestWorkflowArtifacts_Handout(t *testing.T) {
	f := newWorkflowReaders(t)
	set := &models.VariableSet{OrganizationID: f.orgA, Name: "handout-" + uuid.NewString()[:8], Scope: "project", ProjectID: &f.projectA, Priority: true}
	f.create(t, set, func() {
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetVariable{})
		f.db.Where("variable_set_id = ?", set.ID).Delete(&models.VariableSetProject{})
		f.db.Where("id = ?", set.ID).Delete(&models.VariableSet{})
	})
	f.create(t, &models.VariableSetProject{VariableSetID: set.ID, ProjectID: f.projectA}, func() {})
	f.create(t, &models.VariableSetVariable{VariableSetID: set.ID, Key: "ranked", Value: "set", Category: "env"}, func() {})

	const published = `"ranked":"artifact","kept":"` + plainArtifact + `","big":9007199254740993,"ansible_user":"root","ansible_become_password":"x",` +
		`"awx_job_id":"forged","greeting":"{{ lookup('env','HOME') }}","deep":{"a":["{% raw %}"]},"marked":{"__ansible_unsafe":"x"}`
	server := f.runnerServer(t)
	for name, tc := range map[string]struct {
		marker string
		secret []string
	}{
		"plain":  {"", nil},
		"secret": {`"_ansible_no_log":true,`, []string{"big", "kept"}},
	} {
		t.Run(name, func(t *testing.T) {
			run := f.chain(t, f.template, f.template)
			f.runNode(t, run, "{"+tc.marker+published+"}")
			id := f.job(t, "workflow_job_id = ? AND status = 'pending'", run).ID
			handed := f.executorHandout(t, server, id)
			own := handout{ExtraVars: handed.ExtraVars}.ownVariables()
			if got, want := jsonText(t, own), `{"big":9007199254740993,"kept":"`+plainArtifact+`","ranked":"set"}`; got != want {
				t.Errorf("the executor is handed %s, want %s", got, want)
			}
			if got, want := jsonText(t, handed.ExtraVars["awx_job_id"]), jsonText(t, map[string]any{"__ansible_unsafe": f.job(t, "id = ?", id).JobVariables["awx_job_id"]}); got != want {
				t.Errorf("awx_job_id is %s, want the job's own, %s", got, want)
			}
			sensitive := slices.Sorted(slices.Values(handed.SecretExtraVars))
			if !slices.Equal(sensitive, tc.secret) {
				t.Errorf("the sensitive variables are %v, want %v", sensitive, tc.secret)
			}
		})
	}
}

func jsonText(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWorkflowArtifacts_SameProjectOnly(t *testing.T) {
	f := newWorkflowReaders(t)
	run := f.chain(t, f.template, f.template, f.foreign, f.template)
	f.runNode(t, run, `{"_ansible_no_log":true,"secret_name":"`+secretArtifact+`"}`)
	f.runNode(t, run, `{"build":"`+plainArtifact+`"}`)
	foreign, handed := f.runNode(t, run, "")
	if own := handed.ownVariables(); len(own) != 0 || len(handed.SecretExtraVars) != 0 {
		t.Errorf("the play of the other project is handed %v and the sensitive %v, want nothing", own, handed.SecretExtraVars)
	}
	_, handed = f.runNode(t, run, "")
	if want := map[string]any{"build": plainArtifact, "secret_name": secretArtifact}; !maps.Equal(handed.ownVariables(), want) {
		t.Errorf("the play of the publishing project is handed %v, want %v", handed.ownVariables(), want)
	}

	job := "/ansible/jobs/" + foreign.String()
	for _, path := range []string{job, job + "/events", job + "/output", "/projects/" + f.p2.String() + "/ansible/jobs"} {
		wantNoneOf(t, path, f.read(t, path, f.ofP2, http.StatusOK), secretArtifact, plainArtifact, "secret_name")
	}
	response := f.read(t, "/ansible/workflow-jobs/"+run.String(), f.ofP2, http.StatusOK)
	wantNoneOf(t, "the workflow run", response, secretArtifact, plainArtifact, "secret_name")
	wantNodeNames(t, response, map[string][3]string{
		"1": {`[]`, `[]`, `0`},
		"2": {`[]`, `[]`, `1`},
		"3": {`[]`, `[{"name":"build","reason":"other-project"}]`, `1`},
		"4": {`["build"]`, `[]`, `1`},
	})
}

// TestWorkflowArtifacts_SecretName joins the real executor to the API: a play that publishes under a name
// that is a sensitive value of its job, or sets the marker to one, leaves that value in no row and in no
// answer, of its own job, of the workflow run and of the job after it. What else it publishes arrives. Only
// the Ansible programs are stubs.
func TestWorkflowArtifacts_SecretName(t *testing.T) {
	const build = `"build":"17-of-4711"`
	const notice = "Part of the data this play published with set_stats was not kept, because a name in it holds a secret value of the job, and is not passed to later workflow nodes."
	t.Run("a name", func(t *testing.T) {
		testSecretLeftOut(t, `"`+knownSecret+`":1,`+build, "{"+build+"}", "false", []string{notice})
	})
	t.Run("the marker", func(t *testing.T) {
		testSecretLeftOut(t, `"_ansible_no_log":"`+knownSecret+`",`+build, "{}", "true", nil)
	})
}

const knownSecret = "KNOWN_SECRET_4711"

// testSecretLeftOut runs a play that publishes members, and asserts what its job shows of them and says.
func testSecretLeftOut(t *testing.T, members, artifacts, hidden string, wantNotices []string) {
	t.Helper()
	const secret = knownSecret
	f := newWorkflowReaders(t)
	snapshot := playbookTarball(t)
	f.publishFixtureSnapshot(t, f.playbook, nil, snapshot)
	sealed, err := f.variables.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	f.create(t, &models.AnsibleJobTemplateVariable{JobTemplateID: f.template.ID, Category: "env", Key: "api_token", Value: sealed, Sensitive: true, Encrypted: true},
		func() { f.db.Delete(&models.AnsibleJobTemplateVariable{}, "job_template_id = ?", f.template.ID) })

	stubs := t.TempDir()
	published := "{" + members + "}"
	for name, script := range map[string]string{
		"ansible-config": noConfigStub,
		"ansible-playbook": "#!/bin/sh\nprintf '%s' '" + published + "' > \"$STACKWEAVER_ARTIFACTS_FILE\"\n" +
			`echo '{"_event":"stackweaver_artifacts","result":"stored"}'` + "\necho 'the play ran'\n",
	} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte(script), 0o700); err != nil { //nolint:gosec // G306: the stub must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	var sent strings.Builder // what the executor sends, whatever the API makes of it
	var mu sync.Mutex
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/playbook-snapshot") {
			_, _ = w.Write(snapshot)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent.Write(body)
		mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.Header.Set("X-Test-Key", strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.runner.ServeHTTP(w, r)
	}))
	defer api.Close()

	run := f.chain(t, f.template, f.template)
	first := f.job(t, "workflow_job_id = ? AND status = 'pending'", run).ID
	f.startClaimed(t, first, "a1", "job-"+first.String())
	client := executor.NewClient(api.URL, "job-"+first.String(), f.runnerA1.ID.String())
	res := ansibleexec.Execute(t.Context(), client, ansibleexec.Job{ID: first.String()}, ansibleexec.Options{WorkRoot: t.TempDir(), StatusInterval: 50 * time.Millisecond})
	if res.Status != "completed" {
		t.Fatalf("the job ended %+v, want completed", res)
	}
	f.engine.ProcessRunningWorkflows(t.Context())
	next, handed := f.runNode(t, run, "")
	if want := map[string]any{"api_token": secret, "build": "17-of-4711"}; !maps.Equal(handed.ownVariables(), want) {
		t.Errorf("the next play is handed %v, want its own variable and build", handed.ownVariables())
	}
	f.wantArtifacts(t, first, artifacts, hidden, strconv.FormatBool(len(wantNotices) > 0))
	if notices := f.droppedNotices(t, first); !slices.Equal(notices, wantNotices) {
		t.Errorf("the job says %q, want %q", notices, wantNotices)
	}

	texts := map[string]string{"the executor's reports": sent.String()}
	if !strings.Contains(sent.String(), "the play ran") {
		t.Error("the executor reported no output, so this proves nothing")
	}
	for _, job := range []uuid.UUID{first, next} {
		for _, path := range []string{"", "/events", "/output"} {
			path = "/ansible/jobs/" + job.String() + path
			texts[path] = f.read(t, path, f.ofP1, http.StatusOK)
		}
	}
	for _, path := range []string{"/projects/" + f.projectA.String() + "/ansible/jobs", "/ansible/workflow-jobs/" + run.String()} {
		texts[path] = f.read(t, path, f.ada, http.StatusOK)
	}
	for table, where := range map[string]string{
		"ansible_jobs": "workflow_job_id = @run", "ansible_job_events": "job_id IN @jobs", "ansible_workflow_node_jobs": "workflow_job_id = @run",
		"ansible_workflow_jobs": "id = @run", "runner_job_executions": "job_id IN @jobs",
	} {
		var rows string
		query := "SELECT COALESCE(string_agg(to_jsonb(r)::text, ' '), '') FROM " + table + " r WHERE " + where
		if err := f.db.Raw(query, map[string]any{"run": run, "jobs": []uuid.UUID{first, next}}).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		if rows == "" {
			t.Errorf("%s has no rows, so this proves nothing", table)
		}
		texts[table] = rows
	}
	for where, text := range texts {
		wantNoneOf(t, where, text, secret)
	}
}

// TestJobDelete_BeforeItsStepSettles is the answer to a delete of a job whose workflow step has yet to take
// what it published.
func TestJobDelete_BeforeItsStepSettles(t *testing.T) {
	f := newWorkflowReaders(t)
	run := f.chain(t, f.template, f.template)
	id := f.job(t, "workflow_job_id = ? AND status = 'pending'", run).ID
	f.startClaimed(t, id, "a1", "job-"+id.String())
	if rec := f.complete(t, id, "job-"+id.String(), map[string]any{"artifacts": json.RawMessage(`{"build":17}`)}); rec.Code != http.StatusOK {
		t.Fatalf("completing the job: %d (%s)", rec.Code, rec.Body)
	}
	path := "/ansible/jobs/" + id.String()
	rec := authzRequest(t, f.api, http.MethodDelete, path, f.ada, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Try again in a moment") {
		t.Errorf("deleting the job = %d (%s), want 409 that says when", rec.Code, rec.Body)
	}
	f.engine.ProcessRunningWorkflows(t.Context())
	if _, handed := f.runNode(t, run, ""); jsonText(t, handed.ownVariables()) != `{"build":17}` {
		t.Errorf("the next play is handed %v, want build", handed.ownVariables())
	}
	if rec := authzRequest(t, f.api, http.MethodDelete, path, f.ada, nil); rec.Code != http.StatusNoContent {
		t.Errorf("deleting the job once its step has ended = %d (%s), want 204", rec.Code, rec.Body)
	}
}
