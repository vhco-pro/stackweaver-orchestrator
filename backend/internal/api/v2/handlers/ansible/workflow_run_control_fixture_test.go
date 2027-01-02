// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// runControlFixture is the referent fixture with the routes a workflow's runs are read and controlled
// by, and calls that build and drive a workflow through the API as its owner.
type runControlFixture struct{ *referentScopeFixture }

// runControlDB is the database of the tests that run the workflow engine's pass. The pass advances every
// running workflow it finds, so it never runs on the database $TEST_DATABASE_URL names.
var runControlDB = testschema.NewShared("runcontrol_")

func TestMain(m *testing.M) {
	code := m.Run()
	if err := runControlDB.Drop(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = max(code, 1)
	}
	os.Exit(code)
}

func setupRunControl(t *testing.T) *runControlFixture {
	t.Helper()
	db, err := dbtest.Open(t, runControlDB.DSN(t), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := &runControlFixture{seedReferentScope(t, db)}
	// A step may set its own limit.
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.template).Update("ask_limit_on_launch", true).Error; err != nil {
		t.Fatal(err)
	}
	h := f.handler
	f.router.GET("/api/v2/ansible/workflows/:id", h.Get)
	f.router.PUT("/api/v2/ansible/workflows/:id/graph", h.ReplaceGraph)
	f.router.DELETE("/api/v2/ansible/workflows/:id", h.Delete)
	f.router.DELETE("/api/v2/ansible/workflow-nodes/:id", h.DeleteNode)
	f.router.DELETE("/api/v2/ansible/workflow-edges/:id", h.DeleteEdge)
	f.router.GET("/api/v2/ansible/workflows/:id/jobs", h.ListWorkflowJobs)
	f.router.GET("/api/v2/ansible/workflow-jobs/:id", h.GetWorkflowJob)
	f.router.POST("/api/v2/ansible/workflow-node-jobs/:id/approve", h.ApproveWorkflowNode)
	f.router.POST("/api/v2/ansible/workflow-jobs/:id/actions/cancel", h.CancelWorkflowJob)
	f.router.POST("/api/v2/ansible/workflow-jobs/:id/actions/relaunch", h.RelaunchWorkflowJob)
	templates := NewPlaybookHandler(repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewAnsibleJobRepository(f.db), repository.NewAnsibleScheduleRepository(f.db), repository.NewProjectRepository(f.db),
		repository.NewOrganizationRepository(f.db), h.authService, h.rbacService, nil, nil, nil, nil)
	f.router.DELETE("/api/v2/ansible/job-templates/:id", templates.DeleteTemplate)
	return f
}

// call sends a request as user and checks the status of its answer.
func (f *runControlFixture) call(t *testing.T, user uuid.UUID, method, path, body string, want int) []byte {
	t.Helper()
	code, answer := storedAsSentCall(t, f.router, method, "/api/v2"+path, user, body)
	if code != want {
		t.Fatalf("%s %s answered %d %s, want %d", method, path, code, answer, want)
	}
	return answer
}

func (f *runControlFixture) create(t *testing.T, path, resourceType string, attrs map[string]any, relationships map[string]string) string {
	t.Helper()
	return createdResource(t, http.StatusCreated,
		f.call(t, f.admin, http.MethodPost, path, workflowDocument(t, resourceType, attrs, relationships), http.StatusCreated)).ID
}

func (f *runControlFixture) newWorkflow(t *testing.T) string {
	t.Helper()
	return f.create(t, "/organizations/"+f.orgName+"/ansible/workflows", "ansible-workflows",
		map[string]any{"name": "run-control-" + uuid.NewString()[:8]}, map[string]string{"project": f.project})
}

func (f *runControlFixture) templateNode(t *testing.T, workflowID, identifier, limit string) string {
	t.Helper()
	return f.create(t, "/ansible/workflows/"+workflowID+"/nodes", "ansible-workflow-nodes",
		map[string]any{"node-type": "job_template", "identifier": identifier, "limit": limit}, map[string]string{"job-template": f.template})
}

func (f *runControlFixture) approvalNode(t *testing.T, workflowID, identifier string) string {
	t.Helper()
	return f.create(t, "/ansible/workflows/"+workflowID+"/nodes", "ansible-workflow-nodes",
		map[string]any{"node-type": "approval", "identifier": identifier}, nil)
}

func (f *runControlFixture) newEdge(t *testing.T, workflowID, source, target string) string {
	t.Helper()
	return f.create(t, "/ansible/workflows/"+workflowID+"/edges", "ansible-workflow-edges",
		map[string]any{"condition": "on_success"}, map[string]string{"source-node": source, "target-node": target})
}

func (f *runControlFixture) launch(t *testing.T, workflowID string) string {
	t.Helper()
	return createdResource(t, http.StatusCreated, f.call(t, f.admin, http.MethodPost, "/ansible/workflows/"+workflowID+"/launch", "", http.StatusCreated)).ID
}

// newMember is a user of the first organization whose only team holds access there and, when level is
// not empty, that access level in the fixture's project.
func (f *runControlFixture) newMember(t *testing.T, access *models.TeamOrganizationAccess, level string) uuid.UUID {
	t.Helper()
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "runcontrol-" + sfx, Email: "runcontrol-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgID, Name: "runcontrol-" + sfx}
	rows := []any{
		user, team,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
	}
	if access != nil {
		access.ID, access.TeamID = uuid.New(), team.ID
		rows = append(rows, access)
	}
	if level != "" {
		rows = append(rows, &models.TeamProjectAccess{ID: uuid.New(), TeamID: team.ID, ProjectID: uuid.MustParse(f.project), Access: &level})
	}
	for _, row := range rows {
		f.must(t, f.db.Create(row).Error)
	}
	t.Cleanup(func() {
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamProjectAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	return user.ID
}

// runDocument is a run as its read returns it, with its steps by identifier.
type runDocument struct {
	Data  rawResource   `json:"data"`
	Nodes []rawResource `json:"included"`
}

func (f *runControlFixture) readRun(t *testing.T, user uuid.UUID, runID string) (run rawResource, steps map[string]rawResource) {
	t.Helper()
	var doc runDocument
	if err := json.Unmarshal(f.call(t, user, http.MethodGet, "/ansible/workflow-jobs/"+runID, "", http.StatusOK), &doc); err != nil {
		t.Fatal(err)
	}
	steps = make(map[string]rawResource, len(doc.Nodes))
	for _, step := range doc.Nodes {
		steps[text(step.Attributes["identifier"])] = step
	}
	return doc.Data, steps
}

// related is the id a relationship names, or "" when it names nothing or is not there.
func related(t *testing.T, r rawResource, name string) string {
	t.Helper()
	raw, ok := r.Relationships[name]
	if !ok {
		return ""
	}
	var rel jsonapi.Relationship
	if err := json.Unmarshal(raw, &rel); err != nil {
		t.Fatal(err)
	}
	if rel.Data == nil {
		return ""
	}
	return rel.Data.ID
}

// approve approves the step of a run by its identifier.
func (f *runControlFixture) approve(t *testing.T, runID, identifier string) {
	t.Helper()
	_, steps := f.readRun(t, f.admin, runID)
	f.call(t, f.admin, http.MethodPost, "/ansible/workflow-node-jobs/"+steps[identifier].ID+"/approve", "", http.StatusNoContent)
}

// text is a JSON string's value, or the raw JSON of anything else.
func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return string(raw)
	}
	return s
}

// runStatus is a run's stored status.
func (f *runControlFixture) runStatus(t *testing.T, runID string) string {
	t.Helper()
	var run models.AnsibleWorkflowJob
	if err := f.db.First(&run, "id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	return run.Status
}

// jobsOf is the jobs a run started, in the order it started them.
func (f *runControlFixture) jobsOf(t *testing.T, runID string) []models.AnsibleJob {
	t.Helper()
	var jobs []models.AnsibleJob
	if err := f.db.Joins("JOIN ansible_workflow_node_jobs s ON s.ansible_job_id = ansible_jobs.id").
		Where("s.workflow_job_id = ?", runID).Order("ansible_jobs.created_at").Find(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	return jobs
}

// succeed ends a job as a launcher that ran it would, and lets the engine see it.
func (f *runControlFixture) succeed(t *testing.T, jobID uuid.UUID) {
	t.Helper()
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", jobID).Update("status", models.AnsibleJobStatusSuccessful).Error; err != nil {
		t.Fatal(err)
	}
	f.handler.engine.ProcessRunningWorkflows(context.WithoutCancel(t.Context()))
}

// inLockOrder starts the calls one after the other while the workflow's lock is held, each once the one
// before it waits for the lock, and returns when all have ended. The lock serves them in that order.
func (f *runControlFixture) inLockOrder(t *testing.T, workflowID string, calls ...func()) {
	t.Helper()
	tx := f.db.Begin()
	defer tx.Rollback()
	f.must(t, repository.LockWorkflows(tx, []uuid.UUID{uuid.MustParse(workflowID)}))
	var ended sync.WaitGroup
	for i, call := range calls {
		ended.Go(call)
		deadline := time.Now().Add(10 * time.Second)
		for waiting := 0; waiting <= i; time.Sleep(5 * time.Millisecond) {
			f.must(t, f.db.Raw(`SELECT count(*) FROM pg_locks l, (SELECT hashtextextended(?, 0) AS k) x
				WHERE l.locktype = 'advisory' AND NOT l.granted
				AND l.classid::bigint = (x.k >> 32) & 4294967295 AND l.objid::bigint = x.k & 4294967295`, workflowID).Scan(&waiting).Error)
			if time.Now().After(deadline) {
				t.Fatalf("call %d does not wait for the workflow's lock", i+1)
			}
		}
	}
	f.must(t, tx.Commit().Error)
	ended.Wait()
}

func (f *runControlFixture) must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
