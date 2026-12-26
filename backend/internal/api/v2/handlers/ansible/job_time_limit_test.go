// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

// shownLimit is what a job resource says about the job's time limit. A pointer is nil when the
// member is missing.
type shownLimit struct {
	Seconds  *int    `json:"timeout-seconds"`
	Level    *string `json:"timeout-level"`
	TimedOut *bool   `json:"timed-out"`
	Phase    *string `json:"timeout-phase"`
}

// read gets a path with the token and returns the limits shown, by job ID. A single resource and a
// list read alike.
func (f *directLaunchFixture) read(t *testing.T, token, path string) map[string]shownLimit {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
	r.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
	}
	type resource struct {
		ID         string     `json:"id"`
		Attributes shownLimit `json:"attributes"`
	}
	var doc struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var list []resource
	if doc.Data[0] != '[' {
		list = make([]resource, 1)
		if err := json.Unmarshal(doc.Data, &list[0]); err != nil {
			t.Fatal(err)
		}
	} else if err := json.Unmarshal(doc.Data, &list); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]shownLimit, len(list))
	for _, r := range list {
		out[r.ID] = r.Attributes
	}
	return out
}

// The limit is a fact of the job and goes to every job reader; the level says something about a
// setting and follows that setting's own read (AC-02).
func TestJobTimeLimit_WhoSeesTheLevel(t *testing.T) {
	f := setupDirectLaunch(t)
	playbook, inventory := uuid.MustParse(f.playbookP), uuid.MustParse(f.inventoryP)
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.p.ID, PlaybookID: playbook, InventoryID: inventory, Name: "limit-" + f.sfx, TimeoutSeconds: 600}
	job := func(name string, tpl *uuid.UUID, seconds int, level string) *models.AnsibleJob {
		return &models.AnsibleJob{
			ID: uuid.New(), ProjectID: f.p.ID, InventoryID: inventory, TemplateID: tpl, Name: name + f.sfx,
			JobType: models.AnsibleJobTypeRun, Status: models.AnsibleJobStatusRunning, TimeoutSeconds: seconds, TimeoutLevel: level,
		}
	}
	templated := job("limit-tpl-", &template.ID, 600, string(settings.LevelJobTemplate))
	templated.PlaybookID = &playbook
	stopped := job("limit-stopped-", &template.ID, 600, string(settings.LevelJobTemplate))
	stopped.PlaybookID, stopped.Status = &playbook, models.AnsibleJobStatusFailed
	stopped.TimedOut, stopped.TimeoutPhase = true, models.JobTimeoutPhasePlay
	capped := job("limit-capped-", &template.ID, 86400, string(settings.LevelMaximum))
	capped.PlaybookID = &playbook
	command := job("limit-command-", nil, 1800, string(settings.LevelOrganization))
	command.JobType, command.Module = models.AnsibleJobTypeAdHoc, "ping"
	cappedCommand := job("limit-command-capped-", nil, 86400, string(settings.LevelMaximum))
	cappedCommand.JobType, cappedCommand.Module = models.AnsibleJobTypeAdHoc, "ping"
	jobs := []*models.AnsibleJob{templated, stopped, capped, command, cappedCommand}

	// Runs before the fixture's own cleanup, which removes what these rows point at.
	t.Cleanup(func() {
		for _, j := range jobs {
			f.db.Where("id = ?", j.ID).Delete(&models.AnsibleJob{})
		}
		f.db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
	})
	if err := f.db.Create(template).Error; err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if err := f.db.Create(j).Error; err != nil {
			t.Fatalf("seeding job %s: %v", j.Name, err)
		}
	}

	templateLevel, organization, maximum := "job-template", "organization", "maximum"
	for _, caller := range []struct {
		name              string
		access            *models.TeamOrganizationAccess
		template, command string
	}{
		{"job read alone", &models.TeamOrganizationAccess{ReadAnsibleJobs: true}, "", ""},
		{"job and template read", &models.TeamOrganizationAccess{ReadAnsibleJobs: true, ReadAnsibleJobTemplates: true}, templateLevel, ""},
		{"job and project read", &models.TeamOrganizationAccess{ReadAnsibleJobs: true, ReadProjects: true}, "", organization},
	} {
		t.Run(caller.name, func(t *testing.T) {
			token := f.teamKey(t, caller.access, nil)
			want := map[*models.AnsibleJob]string{
				templated: caller.template, stopped: caller.template, capped: maximum,
				command: caller.command, cappedCommand: maximum,
			}
			assert := func(where string, got map[string]shownLimit, j *models.AnsibleJob) {
				t.Helper()
				shown, ok := got[j.ID.String()]
				if !ok {
					t.Errorf("%s does not hold %s", where, j.Name)
					return
				}
				if shown.Seconds == nil || shown.Level == nil || shown.TimedOut == nil || shown.Phase == nil {
					t.Errorf("%s: %s lacks a member: %+v", where, j.Name, shown)
					return
				}
				if *shown.Seconds != j.TimeoutSeconds || *shown.TimedOut != j.TimedOut || *shown.Phase != string(j.TimeoutPhase) {
					t.Errorf("%s: %s shows %d, %v, %q, want %d, %v, %q", where, j.Name,
						*shown.Seconds, *shown.TimedOut, *shown.Phase, j.TimeoutSeconds, j.TimedOut, j.TimeoutPhase)
				}
				if *shown.Level != want[j] {
					t.Errorf("%s: %s shows level %q, want %q", where, j.Name, *shown.Level, want[j])
				}
			}
			for _, j := range jobs {
				assert("the job", f.read(t, token, "/api/v2/ansible/jobs/"+j.ID.String()), j)
			}
			all := f.read(t, token, "/api/v2/organizations/"+f.org.Name+"/ansible/jobs")
			for _, j := range jobs {
				assert("the organization's list", all, j)
			}
			filtered := f.read(t, token, "/api/v2/projects/"+f.p.ID.String()+"/ansible/jobs?filter[job-template-id]="+template.ID.String())
			if len(filtered) != 3 {
				t.Errorf("the template's list holds %d jobs, want 3", len(filtered))
			}
			for _, j := range []*models.AnsibleJob{templated, stopped, capped} {
				assert("the template's list", filtered, j)
			}
		})
	}
}
