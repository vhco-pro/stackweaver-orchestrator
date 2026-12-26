// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A push that launches a check template through the webhook starts a check job with the
// template's diff mode (#1376, AC-10): the webhook's launcher goes through the same template
// launch as a manual launch.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Every row is created under a
// unique name and removed by primary key (see setupAgentPrepFixture). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ -run TestWebhookLaunch_CheckTemplate

//go:build integration

package handlers

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	coreansible "github.com/michielvha/stackweaver/core/services/ansible"
)

func TestWebhookLaunch_CheckTemplateRunsAsCheck(t *testing.T) {
	f := setupAgentPrepFixture(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	tmpl := &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory,
		Name: "webhookcheck-" + uuid.NewString()[:8], AllowSimultaneous: true, LaunchOnWebhook: true,
		JobType: models.AnsibleJobTypeCheck, DiffMode: true,
	}
	if err := f.db.Create(tmpl).Error; err != nil {
		t.Fatalf("seeding the template: %v", err)
	}
	t.Cleanup(func() {
		jobs := f.db.Model(&models.AnsibleJob{}).Select("id").Where("template_id = ?", tmpl.ID)
		f.db.Where("job_id IN (?)", jobs).Delete(&models.AnsibleJobEvent{})
		f.db.Where("template_id = ?", tmpl.ID).Delete(&models.AnsibleJob{})
		f.db.Where("playbook_id = ?", pb.ID).Delete(&models.WorkItem{})
		f.db.Where("id = ?", tmpl.ID).Delete(&models.AnsibleJobTemplate{})
	})

	templateRepo := repository.NewAnsibleJobTemplateRepository(f.db)
	jobs := coreansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), templateRepo, repository.NewProjectRepository(f.db), nil)
	// As in production, the webhook's job service requests the playbook's capture for the launch.
	workItems := coreansible.NewWorkItemService(f.db, nil)
	jobs.SetWorkItems(workItems)
	h := &VCSAppInstallationHandlerV2{}
	h.SetTemplateLauncher(templateRepo, jobs)
	// As in production, the push requests the playbook's capture and the launch runs it.
	capture, err := workItems.RequestPlaybookSnapshot(t.Context(), pb, "webhook")
	if err != nil {
		t.Fatalf("requesting the push's capture: %v", err)
	}

	if launched := h.launchWebhookTemplates(pb, "acme/playbooks", coreansible.PushLaunch{Ref: "release", Commit: pushedCommit}, capture); launched != 1 {
		t.Fatalf("the push launched %d template(s), want 1", launched)
	}
	var job models.AnsibleJob
	if err := f.db.First(&job, "template_id = ?", tmpl.ID).Error; err != nil {
		t.Fatalf("finding the webhook's job: %v", err)
	}
	if job.JobType != models.AnsibleJobTypeCheck || !job.DiffMode {
		t.Errorf("the webhook started a %q job with diff mode %v, want a check job with diff mode", job.JobType, job.DiffMode)
	}
	// A push is nobody's launch (#1620, AC-01).
	if job.LaunchType != "webhook" || job.CreatedBy != nil {
		t.Errorf("the job records launch type %q and actor %v, want webhook and none", job.LaunchType, job.CreatedBy)
	}
}
