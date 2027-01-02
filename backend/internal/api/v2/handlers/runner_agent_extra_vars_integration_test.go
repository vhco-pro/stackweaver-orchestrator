// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/jsonexact"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

func TestJobArtifacts_ExactNumbersReachThePlaybookFile(t *testing.T) {
	f := setupJobVariablesRunWith(t, setupAgentPrepFixture(t))
	for _, name := range []string{"web-1", "web-2"} {
		host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: f.inventory, Name: name, Enabled: true}
		f.create(t, host, func() { f.db.Delete(host) })
	}
	const varsJSON = `{"nested":{"values":[9007199254740993,1.0,0.1234567890123456789,1.230e-5,"9007199254740993",null,true]}}`
	const wantNested = `{"values":[9007199254740993,1.0,0.1234567890123456789,0.00001230,"9007199254740993",null,true]}`
	var vars models.JobExtraVars
	if err := jsonexact.Unmarshal([]byte(varsJSON), &vars); err != nil {
		t.Fatal(err)
	}

	router, server := newExtraVarsExecutorServer(t, f, nil)

	direct, err := f.jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, InventoryID: f.inventory, PlaybookID: f.playbook.ID, AgentPoolID: &f.poolA, ExtraVars: vars,
	})
	if err != nil {
		t.Fatalf("launching the direct job: %v", err)
	}
	workflow, err := f.engine.LaunchWorkflow(t.Context(), f.workflow(t, `{"node_only":9007199254740995}`), nil, vars, nil)
	if err != nil {
		t.Fatalf("launching the workflow: %v", err)
	}
	workflowJob := f.job(t, "workflow_job_id = ?", workflow.ID)
	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{"job_slice_count": 2})
	dbtest.InventoryHosts(t, f.db, f.template.InventoryID, 2)
	firstSlice, _ := f.launch(t, vars)
	first := f.job(t, "id = ?", firstSlice)
	second := f.job(t, "slice_group_id = ? AND slice_number = 2", first.SliceGroupID)

	f.set(t, &models.AnsibleJobTemplate{}, f.template.ID, map[string]any{
		"job_slice_count": 1,
		"extra_vars":      models.ExtraVariables{"nested": json.Number("9007199254740991"), "template_only": true},
	})
	schedule, err := f.scheduler.CreateScheduleFor(t.Context(), ansible.ScheduleSpec{
		OrganizationID: f.orgA, Name: "exact-numbers", Type: models.ScheduleTypeJobTemplate,
		CronExpression: "0 2 * * *", Timezone: "UTC", Target: ansible.ScheduleTarget{JobTemplateID: &f.template.ID},
		Config: models.ScheduleConfig{"extra_vars": map[string]any(vars)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(schedule) })
	manual, err := f.scheduler.RunScheduleNowContext(t.Context(), schedule.ID, &f.ada)
	if err != nil || manual.LastJobID == nil {
		t.Fatalf("running the schedule now: %v (%+v)", err, manual)
	}
	due := time.Now().Truncate(time.Minute)
	f.set(t, &models.AnsibleSchedule{}, schedule.ID, map[string]any{"next_run_at": due})
	var timedID uuid.UUID
	func() {
		f.scheduler.Start()
		defer f.scheduler.Stop()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			var id *uuid.UUID
			if err := f.db.Model(&models.AnsibleSchedule{}).Select("last_job_id").Where("id = ?", schedule.ID).Row().Scan(&id); err != nil {
				t.Fatal(err)
			}
			if id != nil && *id != *manual.LastJobID {
				timedID = *id
				return
			}
		}
		t.Fatal("the scheduler did not launch the due occurrence")
	}()

	for _, tc := range []struct {
		name, nodeValue string
		id              uuid.UUID
		scheduled       bool
	}{
		{name: "direct", id: direct.ID},
		{name: "workflow", nodeValue: "9007199254740995", id: workflowJob.ID},
		{name: "slice 1", id: first.ID},
		{name: "slice 2", id: second.ID},
		{name: "run now", id: *manual.LastJobID, scheduled: true},
		{name: "timed schedule", id: timedID, scheduled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := "job-" + tc.id.String()
			f.claim(t, tc.id, "a1", token)
			wantVars := func(where string, values map[string]json.RawMessage) {
				t.Helper()
				if string(values["nested"]) != wantNested || string(values["node_only"]) != tc.nodeValue {
					t.Errorf("%s holds nested %s and node_only %s, want %s and %s", where,
						values["nested"], values["node_only"], wantNested, tc.nodeValue)
				}
				if tc.scheduled && string(values["template_only"]) != "true" {
					t.Errorf("%s lost template_only: %s", where, values["template_only"])
				}
			}
			rec := runnerDo(t, router, token, http.MethodGet, "/api/v2/runner/jobs/"+tc.id.String()+"/artifacts", nil)
			var raw struct {
				ExtraVars map[string]json.RawMessage `json:"extra_vars"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("getting runner artifacts: status %d, %v (%s)", rec.Code, err, rec.Body)
			}
			wantVars("runner response", raw.ExtraVars)

			file := readExecutorExtraVars(t, server.URL, token, f.runnerA1.ID.String(), tc.id.String())
			wantVars("executor file", file)
		})
	}
}

func newExtraVarsExecutorServer(t *testing.T, f *jobVariablesRun, cs *crypto.CryptoService) (*gin.Engine, *httptest.Server) {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, f.playbook.PlaybookPath), []byte("- hosts: all\n  tasks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive, _, err := syncexec.BuildPlaybookSnapshot(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	store := newSnapshotStore()
	f.publishFixtureSnapshot(t, f.playbook, store, archive)
	handler := &RunnerAgentHandler{
		db:             f.db,
		cryptoService:  cs,
		ansibleJobRepo: repository.NewAnsibleJobRepository(f.db),
		playbookRepo:   repository.NewAnsiblePlaybookRepository(f.db),
		storageClient:  store,
		inventoryService: ansible.NewInventoryService(
			repository.NewAnsibleInventoryRepository(f.db), repository.NewOrganizationRepository(f.db)),
	}
	router := f.router(func(authed *gin.RouterGroup) {
		authed.GET("/jobs/:id/artifacts", middleware.JobData(), handler.GetJobArtifacts)
		authed.GET("/jobs/:id/playbook-snapshot", middleware.JobData(), handler.GetPlaybookSnapshot)
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/artifacts"), strings.HasSuffix(r.URL.Path, "/playbook-snapshot"):
			r.Header.Set("X-Test-Key", strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			router.ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = w.Write([]byte(`{"status":"running"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)

	return router, server
}

func readExecutorExtraVars(t *testing.T, serverURL, token, runnerID, jobID string) map[string]json.RawMessage {
	t.Helper()
	dir := t.TempDir()
	for name, script := range map[string]string{
		"ansible-config": "#!/bin/sh\necho '[]'\n",
		"ansible-playbook": `#!/bin/sh
for arg in "$@"; do
	case "$arg" in
		@*) cp "${arg#@}" "$(dirname "$0")/extra_vars.json"; exit $?;;
	esac
done
exit 1
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // the test runs the local stub
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	client := executor.NewClient(serverURL, token, runnerID)
	opts := ansibleexec.Options{WorkRoot: t.TempDir(), StatusInterval: time.Second}
	if result := ansibleexec.Execute(t.Context(), client, ansibleexec.Job{ID: jobID}, opts); result.Status != "completed" {
		t.Fatalf("execution status = %q, want completed", result.Status)
	}
	rawFile, err := os.ReadFile(filepath.Join(dir, "extra_vars.json"))
	if err != nil {
		t.Fatalf("reading the extra vars file: %v", err)
	}
	var file map[string]json.RawMessage
	if err := json.Unmarshal(rawFile, &file); err != nil {
		t.Fatalf("decoding the extra vars file: %v", err)
	}
	return file
}
