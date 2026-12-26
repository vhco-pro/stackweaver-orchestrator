// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package schema

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// templatePrompts are the four launch flags of a job template.
type templatePrompts struct {
	AskVariablesOnLaunch bool
	AskLimitOnLaunch     bool
	AskTagsOnLaunch      bool
	AskSkipTagsOnLaunch  bool
}

var (
	allPrompts = templatePrompts{true, true, true, true}
	noPrompts  = templatePrompts{}
)

func promptsOf(t *testing.T, db *gorm.DB, template uuid.UUID) templatePrompts {
	t.Helper()
	return scalar[templatePrompts](t, db, `SELECT ask_variables_on_launch, ask_limit_on_launch, ask_tags_on_launch, ask_skip_tags_on_launch
		FROM ansible_job_templates WHERE id = ?`, template)
}

func workflowPrompts(t *testing.T, db *gorm.DB, workflow uuid.UUID) bool {
	t.Helper()
	return scalar[bool](t, db, `SELECT ask_variables_on_launch FROM ansible_workflows WHERE id = ?`, workflow)
}

// promptWorld is a previous release's database with a job template and three workflows, whose stored
// variables flag is on, off and null.
type promptWorld struct {
	*world
	template                        uuid.UUID
	promptedWf, unpromptedWf, unset uuid.UUID
}

func seedPromptWorld(t *testing.T, db *gorm.DB) *promptWorld {
	t.Helper()
	migrateBaseline(t, db)
	w := &promptWorld{world: seedWorld(t, db), promptedWf: uuid.New(), unpromptedWf: uuid.New(), unset: uuid.New()}
	w.template = w.world.template(t, db)
	for id, flag := range map[uuid.UUID]any{w.promptedWf: true, w.unpromptedWf: false, w.unset: nil} {
		mustExec(t, db, `INSERT INTO ansible_workflows (id, name, organization_id, project_id, ask_variables_on_launch) VALUES (?, ?, ?, ?, ?)`,
			id, "wf-"+id.String()[:8], w.org, w.project, flag)
	}
	return w
}

func (w *promptWorld) workflows() []uuid.UUID {
	return []uuid.UUID{w.promptedWf, w.unpromptedWf, w.unset}
}

// TestUpgradeTurnsLaunchPromptsOnOnce (AC-21): the first start turns the flags on for every template
// and workflow that exists, whatever a workflow stored, and a flag turned off afterwards stays off.
func TestUpgradeTurnsLaunchPromptsOnOnce(t *testing.T) {
	db := throwaway(t)
	w := seedPromptWorld(t, db)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := promptsOf(t, db, w.template); got != allPrompts {
		t.Errorf("template after the upgrade = %+v, want every flag on", got)
	}
	for _, id := range w.workflows() {
		if !workflowPrompts(t, db, id) {
			t.Errorf("workflow %s after the upgrade does not prompt for variables", id)
		}
	}

	mustExec(t, db, `UPDATE ansible_job_templates SET ask_limit_on_launch = false WHERE id = ?`, w.template)
	mustExec(t, db, `UPDATE ansible_workflows SET ask_variables_on_launch = false WHERE id = ?`, w.promptedWf)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got, want := promptsOf(t, db, w.template), (templatePrompts{true, false, true, true}); got != want {
		t.Errorf("template after a second start = %+v, want the edit %+v", got, want)
	}
	if workflowPrompts(t, db, w.promptedWf) {
		t.Error("a second start turned a workflow's flag back on")
	}
}

// TestNewTemplatesAndWorkflowsDoNotPrompt (AC-13): a template or workflow stored after the upgrade
// without the flags has them off, through the models and through plain SQL.
func TestNewTemplatesAndWorkflowsDoNotPrompt(t *testing.T) {
	db := throwaway(t)
	w := seedPromptWorld(t, db)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	created := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: w.project, PlaybookID: w.playbook, InventoryID: w.inventory, Name: "new"}
	if err := db.Create(&created).Error; err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{created.ID, w.world.template(t, db)} {
		if got := promptsOf(t, db, id); got != noPrompts {
			t.Errorf("new template = %+v, want every flag off", got)
		}
	}
	workflow := models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: w.org, ProjectID: w.project, Name: "new"}
	if err := db.Create(&workflow).Error; err != nil {
		t.Fatal(err)
	}
	if workflowPrompts(t, db, workflow.ID) {
		t.Error("a new workflow prompts for variables")
	}
}

// TestFailedLaunchPromptsStepIsCompletedByTheNextStart (AC-21): a step that fails after its writes
// leaves the rows and the ledger as they were, and the next start completes it.
func TestFailedLaunchPromptsStepIsCompletedByTheNextStart(t *testing.T) {
	db := throwaway(t)
	w := seedPromptWorld(t, db)
	broken := errors.New("injected failure")
	err := Migrate(t.Context(), db, Options{hook: func(point string) error {
		if point == "in:"+stepLaunchPrompts {
			return broken
		}
		return nil
	}})
	if !errors.Is(err, broken) {
		t.Fatalf("Migrate = %v, want the injected failure", err)
	}
	if got := promptsOf(t, db, w.template); got != noPrompts {
		t.Errorf("template after the failed step = %+v, want its writes rolled back", got)
	}
	if workflowPrompts(t, db, w.unpromptedWf) {
		t.Error("the failed step kept a workflow's flag")
	}
	if ledger(t, db)[stepLaunchPrompts] {
		t.Error("the failed step is recorded")
	}

	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}
	if got := promptsOf(t, db, w.template); got != allPrompts {
		t.Errorf("template after the next start = %+v, want every flag on", got)
	}
	if !workflowPrompts(t, db, w.unpromptedWf) {
		t.Error("the next start left a workflow's flag off")
	}
}

// TestUpgradeKeepsEveryLaunchThatWorked (AC-21): values recorded on the previous release's schema that
// differ from the template's own still reach the job after the upgrade, on each path that sets them.
func TestUpgradeKeepsEveryLaunchThatWorked(t *testing.T) {
	db := throwaway(t)
	w := seedPromptWorld(t, db)
	mustExec(t, db, `UPDATE ansible_job_templates SET "limit" = 'web', tags = 'deploy', skip_tags = 'slow', extra_vars = '{"release":"1.0"}', allow_simultaneous = true
		WHERE id = ?`, w.template)
	mustExec(t, db, `UPDATE ansible_workflows SET extra_vars = '{"color":"blue"}', allow_simultaneous = true WHERE id = ?`, w.unpromptedWf)
	mustExec(t, db, `INSERT INTO ansible_workflow_nodes (id, workflow_id, node_type, identifier, job_template_id, extra_vars)
		VALUES (?, ?, 'job_template', 'deploy', ?, '{"release":"2.0"}')`, uuid.New(), w.unpromptedWf, w.template)
	schedule, older := uuid.New(), uuid.New()
	mustExec(t, db, `INSERT INTO ansible_schedules (id, organization_id, name, type, status, cron_expression, timezone, job_template_id, config)
		VALUES (?, ?, 'nightly', 'job_template', 'enabled', '0 3 * * *', 'UTC', ?, '{"extra_vars":{"release":"2.0"},"limit":"db","tags":"migrate","skip_tags":""}')`,
		schedule, w.org, w.template)
	mustExec(t, db, `INSERT INTO ansible_jobs (id, project_id, inventory_id, playbook_id, template_id, name, status, "limit", tags, skip_tags, extra_vars, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'older', 'successful', 'db', 'migrate', '', '{"release":"2.0"}', now(), now())`, older, w.project, w.inventory, w.playbook, w.template)
	if err := Migrate(t.Context(), db, Options{}); err != nil {
		t.Fatal(err)
	}

	jobRepo, templateRepo := repository.NewAnsibleJobRepository(db), repository.NewAnsibleJobTemplateRepository(db)
	playbookRepo := repository.NewAnsiblePlaybookRepository(db)
	// No queue and no work items: a launch stores its job and dispatches nothing.
	jobs := ansible.NewJobService(jobRepo, playbookRepo, repository.NewAnsibleInventoryRepository(db), templateRepo, repository.NewProjectRepository(db), nil)
	engine := ansible.NewWorkflowEngineService(repository.NewAnsibleWorkflowRepository(db), jobRepo, jobs, nil, nil)
	scheduler := ansible.NewSchedulerService(repository.NewAnsibleScheduleRepository(db), jobRepo, templateRepo, playbookRepo, nil, jobs, repository.NewOrganizationRepository(db))

	limit, tags, none := "db", "migrate", ""
	seen := map[uuid.UUID]bool{older: true}
	for _, path := range []struct {
		name                  string
		launch                func() error
		limit, tags, skipTags string
		vars                  map[string]string
	}{
		{"a template launch", func() error {
			_, err := jobs.LaunchFromTemplateWithOverrides(t.Context(), w.template, ansible.TemplateLaunchOverrides{
				ExtraVars: models.JobExtraVars{"release": "2.0"}, Limit: &limit, Tags: &tags, SkipTags: &none,
			}, nil)
			return err
		}, "db", "migrate", "", map[string]string{"release": "2.0"}},
		{"a workflow launch and a node with variables", func() error {
			_, err := engine.LaunchWorkflow(t.Context(), w.unpromptedWf, nil, map[string]any{"color": "red"}, nil)
			return err
		}, "web", "deploy", "slow", map[string]string{"release": "2.0", "color": "red"}},
		{"a schedule", func() error {
			_, err := scheduler.RunScheduleNowContext(t.Context(), schedule)
			return err
		}, "db", "migrate", "", map[string]string{"release": "2.0"}},
		{"a relaunch of an older job", func() error {
			_, err := jobs.RelaunchJob(t.Context(), older, nil)
			return err
		}, "db", "migrate", "", map[string]string{"release": "2.0"}},
	} {
		if err := path.launch(); err != nil {
			t.Errorf("%s: %v", path.name, err)
			continue
		}
		var all []models.AnsibleJob
		if err := db.Where("template_id = ?", w.template).Find(&all).Error; err != nil {
			t.Fatal(err)
		}
		started := 0
		for _, job := range all {
			if seen[job.ID] {
				continue
			}
			seen[job.ID] = true
			started++
			if job.Limit != path.limit || job.Tags != path.tags || job.SkipTags != path.skipTags {
				t.Errorf("%s: limit %q, tags %q, skip tags %q; want %q, %q, %q", path.name, job.Limit, job.Tags, job.SkipTags, path.limit, path.tags, path.skipTags)
			}
			for name, want := range path.vars {
				if job.ExtraVars[name] != want {
					t.Errorf("%s: %s = %v, want %q", path.name, name, job.ExtraVars[name], want)
				}
			}
		}
		if started != 1 {
			t.Errorf("%s started %d jobs, want 1", path.name, started)
		}
	}
}
