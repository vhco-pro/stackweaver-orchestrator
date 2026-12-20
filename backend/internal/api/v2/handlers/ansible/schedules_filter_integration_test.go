// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

func (f *playbookDetailFixture) scheduleListRoute() {
	db := f.db
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	jobRepo := repository.NewAnsibleJobRepository(db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(db)
	playbookRepo := repository.NewAnsiblePlaybookRepository(db)
	inventoryRepo := repository.NewAnsibleInventoryRepository(db)
	sourceService := ansiblesvc.NewInventorySourceService(repository.NewAnsibleInventorySourceRepository(db), inventoryRepo, repository.NewAnsibleCredentialRepository(db), nil)
	jobService := ansiblesvc.NewJobService(jobRepo, playbookRepo, inventoryRepo, templateRepo, projectRepo, nil)
	scheduler := ansiblesvc.NewSchedulerService(repository.NewAnsibleScheduleRepository(db), jobRepo, templateRepo, playbookRepo, sourceService, jobService, orgRepo)
	h := NewScheduleHandler(scheduler, orgRepo, auth.NewService(repository.NewUserRepository(db)), rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo))
	f.router.GET("/organizations/:name/ansible/schedules", h.ListByOrganization)
}

func (f *playbookDetailFixture) schedule(t *testing.T, orgID uuid.UUID, tpl *models.AnsibleJobTemplate, name string) uuid.UUID {
	t.Helper()
	s := &models.AnsibleSchedule{
		ID: uuid.New(), OrganizationID: orgID, Name: name + "-" + f.sfx, Type: models.ScheduleTypeJobTemplate,
		JobTemplateID: &tpl.ID, CronExpression: "0 3 * * *", Timezone: "UTC",
	}
	f.create(t, s, func() { f.db.Delete(&models.AnsibleSchedule{}, "id = ?", s.ID) })
	return s.ID
}

// TestScheduleList_FiltersByJobTemplate (AC-06): filter[job-template-id] returns only that
// template's schedules in the organization, paginated.
func TestScheduleList_FiltersByJobTemplate(t *testing.T) {
	f := setupPlaybookDetail(t)
	f.scheduleListRoute()
	wanted := f.template(t, "wanted")
	other := f.template(t, "other")
	var want []uuid.UUID
	for i := range 3 {
		want = append(want, f.schedule(t, f.org.ID, wanted, fmt.Sprintf("a-%d", i)))
	}
	f.schedule(t, f.org.ID, other, "b-0")
	// A schedule in another organization that points at the template must not leak in.
	foreign := &models.Organization{ID: uuid.New(), Name: "pbdetail-foreign-" + f.sfx}
	f.create(t, foreign, func() { f.db.Delete(&models.Organization{}, "id = ?", foreign.ID) })
	f.schedule(t, foreign.ID, wanted, "c-0")

	base := "/organizations/" + f.org.Name + "/ansible/schedules?filter[job-template-id]=" + wanted.ID.String()
	seen := map[string]bool{}
	for page := 1; page <= 2; page++ {
		code, body := f.get(t, fmt.Sprintf("%s&page[size]=2&page[number]=%d", base, page))
		if code != http.StatusOK {
			t.Fatalf("page %d = %d %v", page, code, body)
		}
		data, _ := body["data"].([]any)
		for _, d := range data {
			res, _ := d.(map[string]any)
			id, _ := res["id"].(string)
			seen[id] = true
		}
		meta, _ := body["meta"].(map[string]any)
		pg, _ := meta["pagination"].(map[string]any)
		if pg["total-count"] != float64(3) || pg["total-pages"] != float64(2) {
			t.Fatalf("pagination = %v, want 3 schedules over 2 pages", pg)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("filtered list returned %v, want %v", seen, want)
	}
	for _, id := range want {
		if !seen[id.String()] {
			t.Errorf("schedule %s is missing", id)
		}
	}

	if code, _ := f.get(t, "/organizations/"+f.org.Name+"/ansible/schedules?filter[job-template-id]=nope"); code != http.StatusBadRequest {
		t.Errorf("an invalid filter answered %d, want 400", code)
	}
}
