// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The operator's maximum for a time limit (#1618, D4) at the organization and project routes, in the
// effective settings read and in the lifetime of a job token. The template, inventory source and
// workspace routes have the same test in their own packages.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run 'TestRunTimeoutMaximum_|TestEffectiveSettings_MaximumLevel|TestJobToken_NeverOutlivesTheMaximum'

//go:build integration

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

// runTimeoutCeilings are the operator's maximum as it is set, in seconds and as a refusal names it.
// Unset is 24 hours.
var runTimeoutCeilings = []struct {
	env     string
	seconds int
	named   string
}{{"", 86400, "86400 (24 hours)"}, {"172800", 172800, "172800 (48 hours)"}}

// Every route that writes a limit accepts the maximum and refuses more, at the attribute (AC-06).
func TestRunTimeoutMaximum_EveryRoute(t *testing.T) {
	f := setupOrgVersionFixture(t)
	org := f.createOrg(t, "maxlimit-"+f.sfx)
	var created []string
	t.Cleanup(func() { deleteOrganizationsByName(f.db, created) })
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "maxlimit-" + f.sfx}
	if err := f.db.Create(project).Error; err != nil {
		t.Fatal(err)
	}
	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	projects := NewProjectHandlerV2(projectRepo, orgRepo, teamRepo, repository.NewAgentPoolRepository(f.db), repository.NewTagBindingRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), nil, rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo))
	projectRouter := storedAsSentRouter()
	projectRouter.PATCH("/api/v2/projects/:id", projects.UpdateByID)
	projectRouter.PATCH("/api/v2/organizations/:name/projects/:project_name", projects.Update)

	for _, r := range []struct {
		name, method, path, resource string
		create                       bool
		want                         int
	}{
		{"create an organization", http.MethodPost, "/api/v2/organizations", "organizations", true, http.StatusCreated},
		{"update an organization", http.MethodPatch, "/api/v2/organizations/" + org.Name, "organizations", false, http.StatusOK},
		{"update a project", http.MethodPatch, "/api/v2/projects/" + project.ID.String(), "projects", false, http.StatusOK},
		{"update a project by name", http.MethodPatch, "/api/v2/organizations/" + org.Name + "/projects/" + project.Name, "projects", false, http.StatusOK},
	} {
		for _, limit := range runTimeoutCeilings {
			t.Run(r.name+", up to "+limit.named, func(t *testing.T) {
				t.Setenv(settings.EnvRunTimeoutMax, limit.env)
				router := f.router
				if r.resource == "projects" {
					router = projectRouter
				}
				send := func(seconds int) (int, string) {
					attrs := map[string]any{"run-timeout": seconds}
					if r.create {
						name := "maxlimit-new-" + uuid.NewString()[:8]
						created = append(created, name)
						attrs["name"], attrs["email"] = name, name+"@test.local"
					}
					code, body := storedAsSentCall(t, router, r.method, r.path, f.creator.ID, storedAsSentDocument(t, r.resource, attrs))
					return code, string(body)
				}
				for _, refused := range []int{limit.seconds + 1, -1} {
					if code, body := send(refused); code != http.StatusUnprocessableEntity || !strings.Contains(body, limit.named) || !strings.Contains(body, `"source":{"pointer":"/data/attributes/run-timeout"}`) {
						t.Errorf("%d seconds = %d, want a 422 at run-timeout naming %s (%s)", refused, code, limit.named, body)
					}
				}
				if code, body := send(limit.seconds); code != r.want || !strings.Contains(body, fmt.Sprintf(`"run-timeout":%d`, limit.seconds)) {
					t.Errorf("%d seconds = %d, want %d and the value stored (%s)", limit.seconds, code, r.want, body)
				}
			})
		}
	}
}

// The effective settings read names the maximum as the level of a limit it reduced.
func TestEffectiveSettings_MaximumLevel(t *testing.T) {
	t.Setenv(settings.EnvRunTimeoutMax, "3600")
	t.Setenv(settings.EnvRunTimeoutDefault, "")
	t.Setenv(settings.EnvSyncTimeout, "5000")
	f := setupPlatformAdminFixture(t)
	project := &models.Project{ID: uuid.New(), OrganizationID: f.orgA.ID, Name: "effmax-" + f.sfx}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "effmax-" + f.sfx, PlaybookPath: "site.yml"}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.orgA.ID, ProjectID: &project.ID, Name: "effmax-" + f.sfx, Type: models.InventoryTypeDynamic}
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inventory.ID, Name: "effmax-" + f.sfx, Type: models.InventorySourceTypeAWS}
	above := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "effmax-a-" + f.sfx, TimeoutSeconds: 172800}
	below := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "effmax-b-" + f.sfx, TimeoutSeconds: 600}
	ws := &models.Workspace{ProjectID: project.ID, Name: "effmax-" + f.sfx}
	for _, row := range []any{project, playbook, inventory, source, above, below, ws} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		f.db.Where("id IN ?", []uuid.UUID{above.ID, below.ID}).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", source.ID).Delete(&models.AnsibleInventorySource{})
		f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})
	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	h := NewEffectiveSettingsHandlerV2(
		repository.NewWorkspaceRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewAnsibleInventorySourceRepository(f.db), repository.NewAnsibleInventoryRepository(f.db),
		projects, orgs, f.authSvc, rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects),
	)
	r := platformAdminRouter()
	r.GET("/api/v2/workspaces/:id/effective-settings", h.GetWorkspace)
	r.GET("/api/v2/ansible/job-templates/:id/effective-settings", h.GetJobTemplate)
	r.GET("/api/v2/ansible/inventory-sources/:source_id/effective-settings", h.GetInventorySource)

	for _, c := range []struct {
		name, path string
		value      int
		level      string
	}{
		{"a template stored above the maximum", "/api/v2/ansible/job-templates/" + above.ID.String(), 3600, "maximum"},
		{"a template below it", "/api/v2/ansible/job-templates/" + below.ID.String(), 600, "job-template"},
		{"a workspace on the built-in default", "/api/v2/workspaces/" + ws.ID, 3600, "maximum"},
		{"a source on the sync default", "/api/v2/ansible/inventory-sources/" + source.ID.String(), 3600, "maximum"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := platformAdminCall(t, r, http.MethodGet, c.path+"/effective-settings", browserAs(f.owner), "")
			if rec.Code != http.StatusOK {
				t.Fatalf("effective settings = %d %s", rec.Code, rec.Body.String())
			}
			var doc struct {
				Data struct {
					Attributes struct {
						RunTimeout EffectiveSetting[int] `json:"run-timeout"`
					} `json:"attributes"`
				} `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			got := doc.Data.Attributes.RunTimeout
			if got.Level == nil || got.Value != c.value || *got.Level != c.level {
				t.Errorf("run-timeout = %s, want {%d, %s}", rec.Body.String(), c.value, c.level)
			}
		})
	}
}

// A job token lives for its job's limit plus the grace, and the limit is at most the operator's
// maximum whatever the row stores (AC-08). The token also carries the limit the launcher enforces.
func TestJobToken_NeverOutlivesTheMaximum(t *testing.T) {
	t.Setenv(settings.EnvRunTimeoutDefault, "")
	t.Setenv(settings.EnvSyncTimeout, "")
	f := setupWorkItemRunner(t)

	job := func(seconds int) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			j := f.runningJob(t, f.poolA, f.runnerA1)
			if err := f.db.Model(j).Update("timeout_seconds", seconds).Error; err != nil {
				t.Fatal(err)
			}
			return j.ID.String()
		}
	}
	syncItem := func(kind string, seconds int) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			now := time.Now()
			item := &models.WorkItem{
				OrganizationID: f.orgA, ProjectID: &f.projectA, Kind: kind, TriggeredBy: "test", AgentPoolID: &f.poolA,
				QueuedAt: &now, ImageLevel: "platform", TimeoutSeconds: seconds,
			}
			switch kind {
			case models.WorkItemInventoryFileSync:
				item.InventoryID = &f.fileSyncInventory(t, models.InventoryTypeVCS).ID
			case models.WorkItemConstructedRebuild:
				item.InventoryID = &f.fileSyncInventory(t, models.InventoryTypeConstructed).ID
			case models.WorkItemDynamicSourceSync:
				inv, src := f.dynamicInventory(t)
				item.InventoryID, item.InventorySourceID = &inv.ID, &src.ID
			case models.WorkItemPlaybookSnapshot:
				item.PlaybookID = &f.seedPlaybook(t, playbookSpec{}).ID
			}
			if err := f.db.Create(item).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Where("id = ?", item.ID).Delete(&models.WorkItem{}) })
			f.startA1(t, item.ID)
			return item.ID
		}
	}
	cases := []struct {
		name string
		seed func(t *testing.T) string
	}{
		{"an Ansible job that stored 7200 before the maximum", job(7200)},
		{"an Ansible job that stores none", job(0)},
		{"a run", func(t *testing.T) string { return f.seedRun(t, f.runnerA1).ID }},
	}
	for _, kind := range []string{
		models.WorkItemPlaybookSnapshot, models.WorkItemInventoryFileSync, models.WorkItemConstructedRebuild,
		models.WorkItemDynamicSourceSync, models.WorkItemConfigurationSnapshot, models.WorkItemModuleTagSnapshot,
	} {
		cases = append(cases, struct {
			name string
			seed func(t *testing.T) string
		}{"a " + kind + " that stored 7200", syncItem(kind, 7200)})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The row and its claim come from before the operator set the maximum.
			id := c.seed(t)
			t.Setenv(settings.EnvRunTimeoutMax, "3600")
			code, tok := f.token(t, id)
			issued := time.Now()
			if code != http.StatusOK {
				t.Fatalf("token = %d", code)
			}
			// The token was issued before issued was read, so an exact 1 h 15 m ends no later than this.
			latest := issued.Add(75 * time.Minute)
			if tok.ExpiresAt.After(latest) {
				t.Errorf("the token expires %s after 1 h and the 15 minutes of grace", tok.ExpiresAt.Sub(latest))
			}
			if tok.TimeoutSeconds != 3600 {
				t.Errorf("the token carries a limit of %d seconds, want 3600", tok.TimeoutSeconds)
			}
			var key models.APIKey
			if err := f.db.Where("kind = ? AND name LIKE ?", models.APIKeyKindJob, "%"+id+"%").Order("created_at DESC").First(&key).Error; err != nil {
				t.Fatal(err)
			}
			// The database keeps microseconds and may round the last one up.
			if key.ExpiresAt == nil || key.ExpiresAt.After(latest.Add(time.Microsecond)) {
				t.Errorf("the stored key expires at %v, want no later than %v", key.ExpiresAt, latest)
			}
			// A job shows what its newest token enforces.
			var job models.AnsibleJob
			if _, err := uuid.Parse(id); err == nil {
				if err := f.db.First(&job, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				if job.TimeoutSeconds != 3600 || job.TimeoutLevel != "maximum" {
					t.Errorf("the job stores %d seconds from %q, want 3600 from the maximum", job.TimeoutSeconds, job.TimeoutLevel)
				}
			}
		})
	}
}

// What a job runs under is the number it stored at launch: a later change of its template's limit
// does not reach its artifacts (AC-01).
func TestJobTimeLimit_ArtifactsKeepTheLimit(t *testing.T) {
	t.Setenv(settings.EnvRunTimeoutMax, "")
	f := setupAgentPrepFixture(t)
	r, svc := f.credentialRouter()
	f.declareCapabilities(t, f.runnerA1, runnercontract.CapabilityJobToken, runnercontract.CapabilityPlaybookSnapshot)
	suffix := uuid.NewString()[:8]
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.projectA, Name: "limit-" + suffix, PlaybookPath: "site.yml"}
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.projectA, PlaybookID: playbook.ID, InventoryID: f.inventory, Name: "limit-" + suffix, TimeoutSeconds: 600}
	t.Cleanup(func() {
		f.db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
	})
	for _, row := range []any{playbook, template} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	job := f.seedJob(t, nil, f.runnerA1)
	if err := f.db.Model(job).Updates(map[string]any{"template_id": template.ID, "timeout_seconds": 600, "timeout_level": "job-template"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(template).Update("timeout_seconds", 900).Error; err != nil {
		t.Fatal(err)
	}

	code, tok := f.mintJobToken(t, r, svc, "a1", job.ID.String(), "job")
	if code != http.StatusOK {
		t.Fatalf("token = %d", code)
	}
	if tok.TimeoutSeconds != 600 {
		t.Errorf("the launcher is told %d seconds, want 600", tok.TimeoutSeconds)
	}
	rec := runnerDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+job.ID.String()+"/artifacts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts = %d %s", rec.Code, rec.Body)
	}
	var artifacts JobArtifactsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &artifacts); err != nil {
		t.Fatal(err)
	}
	if artifacts.JobConfig == nil || artifacts.JobConfig.TimeoutSeconds != 600 {
		t.Errorf("the artifacts carry %+v, want a limit of 600 seconds", artifacts.JobConfig)
	}
}

// The claim stores the limit it enforces (#1618, D1, D4): a job launched before the operator lowered the
// maximum, or before every launch stored a limit, is told, shown and stopped by one number.
func TestJobTimeLimit_TheClaimStoresWhatItEnforces(t *testing.T) {
	t.Setenv(settings.EnvRunTimeoutDefault, "")
	f := setupClaimRouteFixture(t)
	for _, c := range []struct {
		name        string
		seconds     int
		level       string
		maximum     string
		wantSeconds int
		wantLevel   string
		afterwards  string // the maximum once the job has its token
		wantMessage string // what its timeout says
	}{
		{"above a lowered maximum", 172800, "organization", "86400", 86400, "maximum", "172800", "The job reached its time limit of 24 h and was stopped."},
		{"below the maximum", 5400, "organization", "86400", 5400, "organization", "3600", "The job reached its time limit of 1 h 30 m and was stopped."},
		{"stored none", 0, "", "86400", 7200, "", "3600", "The job reached its time limit of 2 h and was stopped."},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(settings.EnvRunTimeoutMax, c.maximum)
			raw, _ := f.seedStart(t, startRouteCases[0])
			id := uuid.MustParse(raw)
			if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).Updates(map[string]any{"timeout_seconds": c.seconds, "timeout_level": c.level}).Error; err != nil {
				t.Fatal(err)
			}
			if rec := f.do(t, f.token, http.MethodPost, "/jobs/"+raw+"/start", f.expected(startRouteCases[0])); rec.Code != http.StatusOK {
				t.Fatalf("start = %d %s", rec.Code, rec.Body.String())
			}
			holds := func(when string) {
				t.Helper()
				if got := f.ansibleJob(t, id); got.TimeoutSeconds != c.wantSeconds || got.TimeoutLevel != c.wantLevel {
					t.Errorf("%s the job stores %d seconds from %q, want %d from %q", when, got.TimeoutSeconds, got.TimeoutLevel, c.wantSeconds, c.wantLevel)
				}
			}
			holds("after its claim")
			rec := f.do(t, f.token, http.MethodPost, "/jobs/"+raw+"/token", runnercontract.JobTokenRequest{Attempt: 1})
			var token runnercontract.JobToken
			if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil || rec.Code != http.StatusOK || token.TimeoutSeconds != c.wantSeconds {
				t.Fatalf("token = %d with %d seconds (%v), want %d", rec.Code, token.TimeoutSeconds, err, c.wantSeconds)
			}

			t.Setenv(settings.EnvRunTimeoutMax, c.afterwards)
			if rec := f.report(t, id, token, runnercontract.JobCompleteRequest{Status: "failed", TimedOut: true, TimeoutPhase: runnercontract.TimeoutPhaseJob}); rec.Code != http.StatusOK {
				t.Fatalf("complete = %d %s", rec.Code, rec.Body.String())
			}
			holds("after its timeout")
			if got := f.ansibleJob(t, id).ErrorMessage; got != c.wantMessage {
				t.Errorf("the job says %q, want %q", got, c.wantMessage)
			}
		})
	}

	// A job of an earlier release that was already running stored none: its timeout stores what applied.
	t.Run("stored none and claimed before the upgrade", func(t *testing.T) {
		id, token := f.startedAnsibleJob(t)
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).Updates(map[string]any{"timeout_seconds": 0, "timeout_level": ""}).Error; err != nil {
			t.Fatal(err)
		}
		if rec := f.report(t, id, token, runnercontract.JobCompleteRequest{Status: "failed", TimedOut: true}); rec.Code != http.StatusOK {
			t.Fatalf("complete = %d %s", rec.Code, rec.Body.String())
		}
		if got := f.ansibleJob(t, id); got.TimeoutSeconds != 7200 || got.ErrorMessage != jobLimitMessage {
			t.Errorf("the job stores %d seconds and says %q, want 7200 and %q", got.TimeoutSeconds, got.ErrorMessage, jobLimitMessage)
		}
	})
}
