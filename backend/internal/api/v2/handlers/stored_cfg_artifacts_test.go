// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a job is handed of its organization's or project's stored ansible.cfg (#1648, D2): the part
// its play may read and the checked Galaxy servers, each on its own, and never the stored file.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// storeCfg writes a stored ansible.cfg directly, as a release without the check on save did.
func (f *agentPrepFixture) storeCfg(t *testing.T, orgID, projectID *uuid.UUID, content string) {
	t.Helper()
	user := models.User{ID: uuid.New(), ZitadelSubject: "stored-cfg-" + uuid.NewString(), Email: uuid.NewString() + "@test.local"}
	if err := f.db.Create(&user).Error; err != nil {
		t.Fatalf("seeding a user: %v", err)
	}
	row := models.AnsibleConfig{OrganizationID: orgID, ProjectID: projectID, ConfigContent: models.AnsibleConfigContent(content), CreatedByID: user.ID, UpdatedByID: user.ID}
	if err := f.db.Create(&row).Error; err != nil {
		t.Fatalf("storing an ansible.cfg: %v", err)
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", row.ID).Delete(&models.AnsibleConfig{})
		f.db.Unscoped().Where("id = ?", user.ID).Delete(&models.User{})
	})
}

func TestAnsibleArtifacts_StoredCfgParts(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r, svc := f.jobTokenRouterWithCrypto(t)

	other := models.Project{ID: uuid.New(), OrganizationID: f.orgA, Name: "stored-cfg-" + uuid.NewString()[:8]}
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatalf("seeding a project: %v", err)
	}
	t.Cleanup(func() { f.db.Unscoped().Where("id = ?", other.ID).Delete(&models.Project{}) })
	allowProjectOn(t, f.db, f.poolA, other.ID)

	stored := func(forks, name, token string) string {
		return "[defaults]\nforks = " + forks + "\n[galaxy]\nserver_list = " + name + "\n[galaxy_server." + name + "]\nurl = https://" + name + ".example.test/\ntoken = " + token + "\n"
	}
	f.storeCfg(t, &f.orgA, nil, stored("11", "org_hub", "organization-token"))
	f.storeCfg(t, nil, &f.projectA, stored("22", "project_hub", "project-token"))

	for _, tc := range []struct {
		name                             string
		project                          uuid.UUID
		level, general, server, token    string
		otherForks, otherHub, otherToken string
	}{
		{"a project with its own file", f.projectA, runnercontract.AnsibleCfgLevelProject, "[defaults]\nforks = 22\n[galaxy]\n", "project_hub", "project-token", "forks = 11", "org_hub", "organization-token"},
		{"a project without one", other.ID, runnercontract.AnsibleCfgLevelOrganization, "[defaults]\nforks = 11\n[galaxy]\n", "org_hub", "organization-token", "forks = 22", "project_hub", "project-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := f.seedJob(t, nil, f.runnerA1)
			if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Update("project_id", tc.project).Error; err != nil {
				t.Fatal(err)
			}
			if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("artifacts: status %d (%s)", rec.Code, rec.Body.String())
			}
			var arts runnercontract.AnsibleArtifacts
			if err := json.Unmarshal(rec.Body.Bytes(), &arts); err != nil {
				t.Fatalf("decoding the artifacts: %v", err)
			}
			if arts.AnsibleCfg != tc.general || arts.AnsibleCfgLevel != tc.level {
				t.Errorf("the play's part = %q of level %q, want %q of %q", arts.AnsibleCfg, arts.AnsibleCfgLevel, tc.general, tc.level)
			}
			g := arts.StoredGalaxy
			if g == nil || !slices.Equal(g.ServerList, []string{tc.server}) || len(g.Servers) != 1 ||
				g.Servers[0].Name != tc.server || g.Servers[0].URL != "https://"+tc.server+".example.test/" || g.Servers[0].Token != tc.token {
				t.Errorf("stored Galaxy servers = %+v, want %s alone", g, tc.server)
			}
			body := rec.Body.String()
			if n := strings.Count(body, tc.token); n != 1 {
				t.Errorf("the artifacts hold the server's token %d times, want once", n)
			}
			for _, unwanted := range []string{"[galaxy_server", tc.otherForks, tc.otherHub, tc.otherToken} {
				if strings.Contains(body, unwanted) {
					t.Errorf("the artifacts hold %q", unwanted)
				}
			}
		})
	}
}

// A stored file that breaks a rule of the Galaxy part hands nothing over and ends the job with its
// execution, so nothing still counts it as running. The executor's own report is refused as final.
func TestAnsibleArtifacts_StoredGalaxyPartInvalid(t *testing.T) {
	for _, tc := range []struct{ name, stored, rule string }{
		{
			"a short token", "[defaults]\nforks = 11\n[galaxy_server.hub]\nurl = https://hub.example.test/\ntoken = marker\n",
			"section galaxy_server.hub, line 5: a token is at least eight characters",
		},
		{
			"a server's option in the shared section, without a server", "[defaults]\nforks = 11\n[DEFAULT]\ntoken = marker-long-enough\n",
			"section DEFAULT, line 4: an option that a Galaxy server has stands in the section it is for, not in [DEFAULT]",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			r, svc := f.jobTokenRouterWithCrypto(t)
			f.storeCfg(t, &f.orgA, nil, tc.stored)
			job := f.seedJob(t, nil, f.runnerA1)
			if code, _ := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job"); code != http.StatusOK {
				t.Fatalf("mint: %d", code)
			}
			if err := f.db.Create(&models.RunnerJobExecution{RunnerID: f.runnerA1.ID, JobType: models.JobTypeAnsibleJob, JobID: job.ID, Status: models.JobExecutionStatusRunning}).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("job_id = ?", job.ID).Delete(&models.RunnerJobExecution{}) })
			path := "/api/v2/runner/jobs/" + job.ID.String()
			rec := runnerDo(t, r, "job", http.MethodGet, path+"/artifacts", nil)
			want := "The organization's stored ansible.cfg has Galaxy settings that cannot be used: " + tc.rule + ". Save the file again."
			body := rec.Body.String()
			if rec.Code != http.StatusConflict || !strings.Contains(body, want) {
				t.Errorf("artifacts: status %d (%s), want 409 with %q", rec.Code, body, want)
			}
			for _, unwanted := range []string{"marker", "forks", "hub.example.test"} {
				if strings.Contains(body, unwanted) {
					t.Errorf("the refusal holds %q of the stored file: %s", unwanted, body)
				}
			}
			var after models.AnsibleJob
			if err := f.db.First(&after, "id = ?", job.ID).Error; err != nil {
				t.Fatal(err)
			}
			if after.Status != models.AnsibleJobStatusFailed || after.ErrorMessage != want || after.FinishedAt == nil {
				t.Errorf("the job is %s with %q, finished at %v, want it failed and finished with the reason", after.Status, after.ErrorMessage, after.FinishedAt)
			}
			var execution models.RunnerJobExecution
			if err := f.db.First(&execution, "job_id = ?", job.ID).Error; err != nil {
				t.Fatal(err)
			}
			if execution.Status != models.JobExecutionStatusFailed || execution.FinishedAt == nil || execution.ErrorMessage != want {
				t.Errorf("the execution is %s with %q, finished at %v, want it failed and finished with the reason", execution.Status, execution.ErrorMessage, execution.FinishedAt)
			}
			rec = runnerDo(t, r, "job", http.MethodPost, path+"/complete", runnercontract.JobCompleteRequest{RunnerID: f.runnerA1.ID.String(), Status: "failed", ErrorMessage: "late"})
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), runnercontract.ErrorCodeJobTerminal) {
				t.Errorf("the executor's own report: status %d (%s), want the refusal that ends it", rec.Code, rec.Body.String())
			}
		})
	}
}
