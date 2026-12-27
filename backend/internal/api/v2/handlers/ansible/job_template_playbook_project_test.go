// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A job runs a playbook of its own project only, so a job template holds one of its own project
// too. The fixture is the one of referent_scope_neighbours_test.go, with a second project of the
// caller's organization beside it.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestJobTemplatePlaybookProject

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// addSiblingPlaybook stores a second project of the first organization with one playbook.
func (f *neighbourScopeFixture) addSiblingPlaybook(t *testing.T) (project, playbook uuid.UUID) {
	t.Helper()
	var own models.Project
	if err := f.db.First(&own, "id = ?", f.projectID).Error; err != nil {
		t.Fatalf("loading the project: %v", err)
	}
	sfx := uuid.NewString()[:8]
	sibling := &models.Project{ID: uuid.New(), OrganizationID: own.OrganizationID, Name: "nbref-sib-" + sfx}
	row := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: sibling.ID, Name: "nbref-sib-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	t.Cleanup(func() {
		f.db.Where("playbook_id = ?", row.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", row.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", sibling.ID).Delete(&models.Project{})
	})
	for _, r := range []any{sibling, row} {
		if err := f.db.Create(r).Error; err != nil {
			t.Fatalf("seeding %T: %v", r, err)
		}
	}
	return sibling.ID, row.ID
}

func (f *neighbourScopeFixture) templateRow(t *testing.T, id string) models.AnsibleJobTemplate {
	t.Helper()
	var row models.AnsibleJobTemplate
	if err := f.db.First(&row, "id = ?", id).Error; err != nil {
		t.Fatalf("loading template %s: %v", id, err)
	}
	return row
}

func (f *neighbourScopeFixture) playbookNotFound() string {
	return fmt.Sprintf("playbook not found in project %q", f.projectName)
}

func TestJobTemplatePlaybookProject_Create(t *testing.T) {
	f := setupNeighbourScope(t)
	sibling, siblingPlaybook := f.addSiblingPlaybook(t)
	orgTemplates, _, _ := f.templateWrites()

	t.Run("a playbook of another project than the one named is refused", func(t *testing.T) {
		before := f.stored(t)
		code, body := f.call(t, http.MethodPost, orgTemplates,
			neighbourDocument(t, "ansible-job-templates", neighbourName(), f.own("playbook", siblingPlaybook.String()), nil))
		assertBadRequest(t, code, body, f.playbookNotFound())
		if after := f.stored(t); after != before {
			t.Errorf("the refused create stored rows: %+v, want %+v", after, before)
		}
	})
	// Whichever of the two projects is the organization's first, one of these cases is not in it.
	for name, want := range map[string]struct{ project, playbook uuid.UUID }{
		"the first project's playbook":  {f.projectID, uuid.MustParse(f.playbook)},
		"the second project's playbook": {sibling, siblingPlaybook},
	} {
		t.Run("without a project the template belongs to the project of "+name, func(t *testing.T) {
			code, body := f.call(t, http.MethodPost, orgTemplates, neighbourDocument(t, "ansible-job-templates", neighbourName(),
				map[string]string{"playbook": want.playbook.String(), "inventory": f.inventoryID}, nil))
			created := createdResource(t, code, body)
			if row := f.templateRow(t, created.ID); row.ProjectID != want.project {
				t.Errorf("the template belongs to project %s, want %s", row.ProjectID, want.project)
			}
		})
	}
	t.Run("without a project a playbook of another organization reads as one that does not exist", func(t *testing.T) {
		for _, id := range []string{f.otherPlaybook, uuid.NewString()} {
			code, body := f.call(t, http.MethodPost, orgTemplates, neighbourDocument(t, "ansible-job-templates", neighbourName(),
				map[string]string{"playbook": id, "inventory": f.inventoryID}, nil))
			assertBadRequest(t, code, body, "playbook not found")
		}
	})
}

func TestJobTemplatePlaybookProject_Update(t *testing.T) {
	f := setupNeighbourScope(t)
	_, siblingPlaybook := f.addSiblingPlaybook(t)
	_, template, _ := f.templateWrites()
	patch := func(t *testing.T, playbook, description string) (int, []byte) {
		t.Helper()
		return f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates",
			map[string]any{"description": description}, map[string]string{"playbook": playbook}, nil))
	}

	t.Run("a change to a playbook of another project is refused whole", func(t *testing.T) {
		code, body := patch(t, siblingPlaybook.String(), "refused")
		assertBadRequest(t, code, body, f.playbookNotFound())
		if row := f.templateRow(t, f.template.String()); row.PlaybookID.String() != f.playbook || row.Description == "refused" {
			t.Errorf("the refused update stored playbook %s and description %q", row.PlaybookID, row.Description)
		}
	})
	// A template stored before the check may hold such a playbook. The edit dialog and Terraform
	// send the playbook with every update, so repeating it must not block the other settings.
	t.Run("an update that repeats the stored playbook goes through", func(t *testing.T) {
		f.exec(t, "UPDATE ansible_job_templates SET playbook_id = ? WHERE id = ?", siblingPlaybook, f.template)
		code, body := patch(t, siblingPlaybook.String(), "repeated")
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", code, body)
		}
		if row := f.templateRow(t, f.template.String()); row.Description != "repeated" {
			t.Errorf("description = %q, want the update stored", row.Description)
		}
	})
	t.Run("such a template can be given a playbook of its own project", func(t *testing.T) {
		code, body := patch(t, f.playbook, "corrected")
		if code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", code, body)
		}
		if row := f.templateRow(t, f.template.String()); row.PlaybookID.String() != f.playbook {
			t.Errorf("stored playbook %s, want %s", row.PlaybookID, f.playbook)
		}
	})
}

func TestJobTemplatePlaybookProject_Launch(t *testing.T) {
	f := setupNeighbourScope(t)
	_, siblingPlaybook := f.addSiblingPlaybook(t)
	f.exec(t, "UPDATE ansible_job_templates SET playbook_id = ? WHERE id = ?", siblingPlaybook, f.template)

	before := f.stored(t)
	code, body := f.call(t, http.MethodPost, "/api/v2/ansible/job-templates/"+f.template.String()+"/launch", "")
	if code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (%s)", code, body)
	}
	if want := "Choose a playbook of the template's project"; !strings.Contains(string(body), want) {
		t.Errorf("the answer does not say what to do: %s, want %q in it", body, want)
	}
	if after := f.stored(t); after != before {
		t.Errorf("the refused launch stored rows: %+v, want %+v", after, before)
	}
}

// A direct launch runs in its playbook's project (#1438). The caller here owns the organization, so
// a playbook of a sibling project is one it may read, and the request is refused for naming another
// project than the playbook's. A playbook of another organization reads as one that does not exist.
func TestJobTemplatePlaybookProject_DirectLaunch(t *testing.T) {
	f := setupNeighbourScope(t)
	_, siblingPlaybook := f.addSiblingPlaybook(t)
	launch := func(id string) (int, []byte) {
		return f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/jobs",
			neighbourDocument(t, "ansible-jobs", neighbourName(), f.own("playbook", id), nil))
	}
	before := f.stored(t)
	code, body := launch(siblingPlaybook.String())
	assertBadRequest(t, code, body, "The playbook does not belong to the project the request names")

	codeMissing, missing := launch(uuid.NewString())
	codeForeign, foreign := launch(f.otherPlaybook)
	if codeMissing != http.StatusNotFound || detail(t, missing) != "Playbook not found" {
		t.Errorf("a missing playbook answers %d %s, want 404 Playbook not found", codeMissing, missing)
	}
	if codeForeign != codeMissing || string(foreign) != string(missing) {
		t.Errorf("another organization's playbook answers %d %s, a missing one %d %s; want the same", codeForeign, foreign, codeMissing, missing)
	}
	if after := f.stored(t); after != before {
		t.Errorf("the refused launches stored rows: %+v, want %+v", after, before)
	}
}

// Run now on a schedule of such a template says what is wrong, as the launch does.
func TestJobTemplatePlaybookProject_ScheduleRunNow(t *testing.T) {
	f := setupRequestContract(t)
	var template models.AnsibleJobTemplate
	if err := f.db.Preload("Project").First(&template, "id = ?", f.templateID).Error; err != nil {
		t.Fatalf("loading the template: %v", err)
	}
	sfx := uuid.NewString()[:8]
	sibling := &models.Project{ID: uuid.New(), OrganizationID: template.Project.OrganizationID, Name: "runnow-sib-" + sfx}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: sibling.ID, Name: "runnow-sib-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	setPlaybook := func(id uuid.UUID) error {
		return f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", template.ID).Update("playbook_id", id).Error
	}
	t.Cleanup(func() {
		if err := setPlaybook(template.PlaybookID); err != nil {
			t.Errorf("restoring the template's playbook: %v", err)
		}
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", sibling.ID).Delete(&models.Project{})
	})
	for _, row := range []any{sibling, playbook} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	if err := setPlaybook(playbook.ID); err != nil {
		t.Fatal(err)
	}
	doc := f.accepted(t, http.MethodPost, "/ansible/schedules/"+f.scheduleID+"/actions/run-now", "", http.StatusConflict)
	if len(doc.Errors) != 1 || doc.Errors[0].Detail != templatePlaybookProjectDetail {
		t.Errorf("errors = %+v, want %q", doc.Errors, templatePlaybookProjectDetail)
	}
}
