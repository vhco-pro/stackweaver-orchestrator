// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

// projectJobsRoute serves a project's jobs the way ansible_routes.go registers them.
func (f *playbookDetailFixture) projectJobsRoute() {
	orgRepo := repository.NewOrganizationRepository(f.db)
	projectRepo := repository.NewProjectRepository(f.db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(f.db)
	jobs := NewJobHandler(
		ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
			repository.NewAnsibleInventoryRepository(f.db), templateRepo, projectRepo, nil),
		projectRepo, orgRepo, templateRepo, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo),
	)
	f.router.GET("/projects/:id/ansible/jobs", jobs.ListByProject)
}

// TestProjectJobs_FilterByJobTemplate (#1312, AC-12): the project jobs list narrows to one template
// with filter[job-template-id], and a reader whose only grant is read on the project gets the
// template's jobs from it.
func TestProjectJobs_FilterByJobTemplate(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.projectJobsRoute()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	mine, other := f.template(t, "filter-mine"), f.template(t, "filter-other")
	want := []string{
		f.job(t, mine, models.AnsibleJobStatusSuccessful, base.Add(2*time.Minute), nil).String(),
		f.job(t, mine, models.AnsibleJobStatusFailed, base.Add(time.Minute), nil).String(),
	}
	f.job(t, other, models.AnsibleJobStatusSuccessful, base.Add(3*time.Minute), nil)

	ids := func(body map[string]any) []string {
		var out []string
		list, _ := body["data"].([]any)
		for _, d := range list {
			res, _ := d.(map[string]any)
			id, _ := res["id"].(string)
			out = append(out, id)
		}
		return out
	}
	path := "/projects/" + f.project.ID.String() + "/ansible/jobs?filter[job-template-id]=" + mine.ID.String()
	code, body := f.get(t, path)
	if code != http.StatusOK || !slices.Equal(ids(body), want) {
		t.Fatalf("owner: %d %v, want the template's two jobs newest first %v", code, ids(body), want)
	}
	code, body = f.get(t, path, f.projectReader(t, "project-readers", "read"))
	if code != http.StatusOK || !slices.Equal(ids(body), want) {
		t.Fatalf("project reader: %d %v, want %v", code, ids(body), want)
	}
	if code, _ := f.get(t, "/projects/"+f.project.ID.String()+"/ansible/jobs?filter[job-template-id]=nope"); code != http.StatusBadRequest {
		t.Errorf("a malformed filter answered %d, want 400", code)
	}
}
