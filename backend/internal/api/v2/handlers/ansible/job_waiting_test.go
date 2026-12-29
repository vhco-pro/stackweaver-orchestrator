// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a job that has not started waits for (#1610, D4, AC-08), read through the single job route.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestJobWaitingFor

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

type jobWaitingFixture struct {
	*neighbourScopeFixture
	jobs       *ansiblesvc.JobService
	playbookID uuid.UUID
}

func setupJobWaiting(t *testing.T) *jobWaitingFixture {
	t.Helper()
	f := &jobWaitingFixture{neighbourScopeFixture: setupNeighbourScope(t)}
	f.playbookID = uuid.MustParse(f.playbook)
	orgRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(f.db)
	f.jobs = ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), templateRepo, projectRepo, nil)
	f.jobs.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(f.db))
	f.jobs.SetWorkItems(ansiblesvc.NewWorkItemService(f.db, nil))
	handler := NewJobHandler(f.jobs, projectRepo, orgRepo, templateRepo, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(f.db), projectRepo))
	f.router = storedAsSentRouter()
	f.router.GET("/api/v2/ansible/jobs/:id", handler.Get)
	f.router.GET("/api/v2/organizations/:name/ansible/jobs", handler.ListByOrganization)
	t.Cleanup(func() {
		f.db.Where("inventory_id = ? OR playbook_id = ?", f.inventory, f.playbookID).Delete(&models.WorkItem{})
	})
	return f
}

// seed stores a job of the fixture's playbook, held unless fields says otherwise.
func (f *jobWaitingFixture) seed(t *testing.T, fields func(job *models.AnsibleJob)) *models.AnsibleJob {
	t.Helper()
	job := &models.AnsibleJob{ID: uuid.New(), ProjectID: f.projectID, PlaybookID: &f.playbookID, InventoryID: f.inventory, Name: "waiting", Status: models.AnsibleJobStatusPending}
	if fields != nil {
		fields(job)
	}
	if err := f.db.Create(job).Error; err != nil {
		t.Fatal(err)
	}
	return job
}

// updateRow changes columns of one row the fixture owns.
func (f *jobWaitingFixture) updateRow(t *testing.T, model any, id uuid.UUID, updates map[string]any) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).Updates(updates).Error; err != nil {
		t.Fatal(err)
	}
}

// syncOnLaunch makes a launch sync the inventory's source.
func (f *jobWaitingFixture) syncOnLaunch(t *testing.T) {
	t.Helper()
	f.updateRow(t, &models.AnsibleInventorySource{}, f.source, map[string]any{"enabled": true, "update_on_launch": true})
}

// freshPlaybook connects the playbook to a repository, so that a launch captures it.
func (f *jobWaitingFixture) freshPlaybook(t *testing.T) {
	t.Helper()
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub, InstallationID: "4244", AccountName: "wait-" + uuid.NewString()[:8]}
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", f.playbookID).Update("vcs_connection_id", nil)
		f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
	})
	f.updateRow(t, &models.AnsiblePlaybook{}, f.playbookID, map[string]any{
		"source_mode": models.PlaybookSourceModeFresh, "vcs_connection_id": conn.ID, "vcs_repository": "acme/playbooks", "vcs_branch": "main",
	})
}

// runner is a launcher that can have claimed a job.
func (f *jobWaitingFixture) runner(t *testing.T) uuid.UUID {
	t.Helper()
	runner := &models.Runner{ID: uuid.New(), Name: "waiting-" + uuid.NewString()[:8], Status: models.RunnerStatusOnline, LastHeartbeatAt: new(time.Now()), MaxConcurrentJobs: 4}
	if err := f.db.Create(runner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Model(&models.AnsibleJob{}).Where("runner_id = ?", runner.ID).Update("runner_id", nil)
		f.db.Where("id = ?", runner.ID).Delete(&models.Runner{})
	})
	return runner.ID
}

func (f *jobWaitingFixture) launch(t *testing.T) *models.AnsibleJob {
	t.Helper()
	job, err := f.jobs.LaunchJob(t.Context(), ansiblesvc.LaunchJobInput{ProjectID: f.projectID, PlaybookID: f.playbookID, InventoryID: f.inventory})
	if err != nil {
		t.Fatalf("launching: %v", err)
	}
	if job.QueuedAt != nil {
		t.Fatal("the launch was not held")
	}
	return job
}

// want reads the job through the API and compares its waiting-for.
func (f *jobWaitingFixture) want(t *testing.T, job *models.AnsibleJob, want ...string) {
	t.Helper()
	code, body := storedAsSentCall(t, f.router, http.MethodGet, "/api/v2/ansible/jobs/"+job.ID.String(), f.member, "")
	if code != http.StatusOK {
		t.Fatalf("GET = %d (%s)", code, body)
	}
	list, ok := inventoryAttr(t, body, "waiting-for").([]any)
	if !ok {
		t.Errorf("waiting-for = %#v, want the list %q", inventoryAttr(t, body, "waiting-for"), want)
		return
	}
	got := make([]string, 0, len(list))
	for _, entry := range list {
		s, _ := entry.(string)
		got = append(got, s)
	}
	if !slices.Equal(got, want) {
		t.Errorf("waiting-for = %q, want %q", got, want)
	}
}

func TestJobWaitingFor(t *testing.T) {
	t.Run("inventory refresh", func(t *testing.T) {
		f := setupJobWaiting(t)
		f.syncOnLaunch(t)
		job := f.launch(t)
		f.want(t, job, "inventory-refresh")
		if err := f.db.Model(&models.WorkItem{}).Where("inventory_source_id = ?", f.source).
			Updates(map[string]any{"status": models.WorkItemStatusCompleted, "finished_at": time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		// Nothing holds the job now; the next release pass queues it.
		f.want(t, job)
	})

	t.Run("playbook capture", func(t *testing.T) {
		f := setupJobWaiting(t)
		f.freshPlaybook(t)
		job := f.launch(t)
		// state is every column a release writes on the job, and the playbook's row version and lock.
		state := func() string {
			t.Helper()
			var s string
			if err := f.db.Raw(`SELECT concat_ws(' ', j.xmin, j.xmax, j.playbook_snapshot_upload_id, j.source_commit, j.source_vcs_provider,
				j.source_repository, j.source_vcs_account, p.xmin, p.xmax) FROM ansible_jobs j JOIN ansible_playbooks p ON p.id = j.playbook_id WHERE j.id = ?`, job.ID).
				Scan(&s).Error; err != nil {
				t.Fatal(err)
			}
			return s
		}
		// A second job has its snapshot, behind a capture of the same playbook that is not its own.
		upload := uuid.New()
		other := f.seed(t, func(j *models.AnsibleJob) { j.PlaybookSnapshotUploadID = &upload })
		pull := models.PlacementImagePull{ImagePull: models.ImagePull{Image: "registry.example.test/platform/ansible:1", Reason: "access refused"}}
		var item models.WorkItem
		if err := f.db.First(&item, "id = ?", job.PlaybookCaptureWorkItemID).Error; err != nil || !item.PlaybookSnapshotJobOnly {
			t.Fatalf("reading the job-only capture: job-only = %v, %v", item.PlaybookSnapshotJobOnly, err)
		}
		capture := f.db.Model(&models.WorkItem{}).Where("id = ?", job.PlaybookCaptureWorkItemID)
		if err := capture.UpdateColumn("placement_identity", repository.PlacementImagePullColumn(&pull)).Error; err != nil {
			t.Fatal(err)
		}
		wantPull := func(job *models.AnsibleJob, want string) {
			t.Helper()
			code, body := storedAsSentCall(t, f.router, http.MethodGet, "/api/v2/ansible/jobs/"+job.ID.String(), f.member, "")
			if code != http.StatusOK {
				t.Fatalf("GET = %d (%s)", code, body)
			}
			attrs, _ := inventoryAttr(t, body, "placement").(map[string]any)
			got, _ := attrs["image-pull"].(string)
			if got != want {
				t.Errorf("image-pull = %q, want %q", got, want)
			}
		}

		before := state()
		f.want(t, job, "playbook-capture")
		wantPull(job, "Waiting for image registry.example.test/platform/ansible:1: access refused")
		f.want(t, other)
		wantPull(other, "")
		// A mismatched scope cannot supply placement details for this job.
		if err := capture.UpdateColumn("project_id", f.otherProject).Error; err != nil {
			t.Fatal(err)
		}
		wantPull(job, "")
		if err := capture.UpdateColumn("project_id", f.projectID).Error; err != nil {
			t.Fatal(err)
		}
		if err := capture.UpdateColumn("placement_identity", repository.PlacementImagePullColumn(nil)).Error; err != nil {
			t.Fatal(err)
		}
		f.want(t, job, "playbook-capture")
		wantPull(job, "")

		// The capture ends in a state a release settles: the read reports nothing and leaves it to the release.
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", job.PlaybookCaptureWorkItemID).
			Updates(map[string]any{"status": models.WorkItemStatusCompleted, "finished_at": time.Now(), "playbook_snapshot_upload_id": upload}).Error; err != nil {
			t.Fatal(err)
		}
		f.want(t, job)
		if after := state(); after != before {
			t.Errorf("reading the job changed it or its playbook: %q, was %q", after, before)
		}
	})

	t.Run("capture of a source the playbook no longer has", func(t *testing.T) {
		f := setupJobWaiting(t)
		f.freshPlaybook(t)
		job := f.launch(t)
		f.updateRow(t, &models.AnsiblePlaybook{}, f.playbookID, map[string]any{"vcs_branch": "other"})
		f.want(t, job)
	})

	t.Run("template", func(t *testing.T) {
		f := setupJobWaiting(t)
		f.updateRow(t, &models.AnsibleJobTemplate{}, f.template, map[string]any{"allow_simultaneous": false})
		now := time.Now()
		held := f.seed(t, func(j *models.AnsibleJob) { j.TemplateID = &f.template })
		slice := f.seed(t, func(j *models.AnsibleJob) {
			group := uuid.New()
			j.TemplateID, j.SliceNumber, j.SliceCount, j.SliceGroupID = &f.template, 1, 2, &group
		})
		f.want(t, held)
		active := f.seed(t, func(j *models.AnsibleJob) {
			j.TemplateID, j.Status, j.QueuedAt, j.StartedAt = &f.template, models.AnsibleJobStatusRunning, &now, &now
		})
		f.want(t, held, "template-job")
		f.want(t, slice)

		// Two reasons at once; a release passes no slice over for its disabled template.
		f.updateRow(t, &models.AnsibleJobTemplate{}, f.template, map[string]any{"disabled": true})
		f.want(t, held, "template-job", "template-disabled")
		f.want(t, slice)
		f.updateRow(t, &models.AnsibleJobTemplate{}, f.template, map[string]any{"allow_simultaneous": true})
		f.want(t, held, "template-disabled")
		f.updateRow(t, &models.AnsibleJobTemplate{}, f.template, map[string]any{"disabled": false})
		f.want(t, held)
		f.want(t, active)
	})

	t.Run("refresh and capture", func(t *testing.T) {
		f := setupJobWaiting(t)
		f.syncOnLaunch(t)
		f.freshPlaybook(t)
		f.want(t, f.launch(t), "inventory-refresh", "playbook-capture")
	})

	t.Run("released", func(t *testing.T) {
		f := setupJobWaiting(t)
		now := time.Now()
		runner := f.runner(t)
		queued := f.seed(t, func(j *models.AnsibleJob) { j.QueuedAt = &now })
		claimed := f.seed(t, func(j *models.AnsibleJob) { j.QueuedAt, j.RunnerID = &now, &runner })
		running := f.seed(t, func(j *models.AnsibleJob) {
			j.QueuedAt, j.StartedAt, j.RunnerID, j.Status = &now, &now, &runner, models.AnsibleJobStatusRunning
		})
		finished := f.seed(t, func(j *models.AnsibleJob) {
			j.QueuedAt, j.StartedAt, j.FinishedAt, j.Status = &now, &now, &now, models.AnsibleJobStatusSuccessful
		})
		canceled := f.seed(t, func(j *models.AnsibleJob) { j.FinishedAt, j.Status = &now, models.AnsibleJobStatusCanceled })
		f.want(t, queued, "launcher")
		for _, job := range []*models.AnsibleJob{claimed, running, finished, canceled} {
			f.want(t, job)
		}

		code, body := storedAsSentCall(t, f.router, http.MethodGet, "/api/v2/organizations/"+f.orgName+"/ansible/jobs", f.member, "")
		var doc struct {
			Data []storedAsSentResource `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || code != http.StatusOK || len(doc.Data) != 5 {
			t.Fatalf("the job list = %d with %d jobs, err %v (%s)", code, len(doc.Data), err, body)
		}
		for _, job := range doc.Data {
			if got, present := job.Attributes["waiting-for"]; present {
				t.Errorf("job %s in the list has waiting-for %v, want no such member", job.ID, got)
			}
		}
	})
}
