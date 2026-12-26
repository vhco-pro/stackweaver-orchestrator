// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A direct job launch takes an optional `source-mode` attribute (#725): cached or fresh runs that
// one job with the mode it names, and anything else is a 400 that stores no job. What the mode
// does to the job's snapshot is proven in core/services/ansible/job_source_mode_integration_test.go;
// this test holds the HTTP contract.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package ansible

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestLaunchByOrganization_SourceMode(t *testing.T) {
	f := setupNeighbourScope(t)
	path := "/api/v2/organizations/" + f.orgName + "/ansible/jobs"
	document := func(t *testing.T, mode string) string {
		attrs := neighbourName()
		attrs["source-mode"] = mode
		return neighbourDocument(t, "ansible-jobs", attrs, f.own("", ""), nil)
	}
	jobs := func(t *testing.T) int64 {
		t.Helper()
		var n int64
		if err := f.db.Model(&models.AnsibleJob{}).Where("project_id = ?", f.projectID).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The fixture's playbook has no VCS source, so there is no mode a launch could set for it.
	for _, mode := range []string{"latest", "", models.PlaybookSourceModeCached, models.PlaybookSourceModeFresh} {
		t.Run(fmt.Sprintf("source-mode %q is refused", mode), func(t *testing.T) {
			before := jobs(t)
			code, body := f.call(t, http.MethodPost, path, document(t, mode))
			assertStatus(t, "the launch", code, body, http.StatusBadRequest)
			assertPointers(t, "the launch", body, "/data/attributes/source-mode")
			if after := jobs(t); after != before {
				t.Errorf("a refused launch stored %d job(s)", after-before)
			}
		})
	}
	t.Run("null keeps the playbook's own", func(t *testing.T) {
		attrs := neighbourName()
		attrs["source-mode"] = nil
		code, body := f.call(t, http.MethodPost, path, neighbourDocument(t, "ansible-jobs", attrs, f.own("", ""), nil))
		if got, present := createdResource(t, code, body).Attributes["source-mode"]; !present || got != "" {
			t.Errorf("job source-mode = %v (present %t), want the empty mode of a playbook without a VCS source", got, present)
		}
	})
	// The launch reaches the snapshot choice: a fresh playbook with a current published snapshot
	// runs that snapshot when the launch names cached. Without the override the job would need a
	// capture, which this fixture's job service cannot request.
	t.Run("cached runs the published snapshot of a fresh VCS playbook", func(t *testing.T) {
		playbookID := uuid.MustParse(f.playbook)
		var project models.Project
		if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
			t.Fatal(err)
		}
		conn := &models.VCSConnection{
			ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub,
			InstallationID: "4242", AccountName: "srcmode-" + uuid.NewString()[:8],
		}
		item := &models.WorkItem{ID: "wi-" + uuid.NewString()}
		upload := &models.PlaybookSnapshotUpload{ID: uuid.New()}
		// Registered before any write, so it removes whatever the setup managed to create.
		t.Cleanup(func() {
			steps := []*gorm.DB{
				f.db.Where("playbook_id = ?", playbookID).Delete(&models.AnsibleJob{}),
				f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", playbookID).Updates(map[string]any{
					"published_snapshot_id": nil, "vcs_connection_id": nil, "vcs_repository": "", "source_mode": models.PlaybookSourceModeCached,
				}),
				f.db.Where("id = ?", upload.ID).Delete(&models.PlaybookSnapshotUpload{}),
				f.db.Where("id = ?", item.ID).Delete(&models.WorkItem{}),
				f.db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}),
			}
			for _, step := range steps {
				if step.Error != nil {
					t.Errorf("cleaning up: %v", step.Error)
				}
			}
		})
		if err := f.db.Create(conn).Error; err != nil {
			t.Fatal(err)
		}
		var playbook models.AnsiblePlaybook
		if err := f.db.Model(&models.AnsiblePlaybook{ID: playbookID}).Updates(map[string]any{
			"vcs_connection_id": conn.ID, "vcs_repository": "acme/playbooks", "vcs_branch": "main",
			"source_mode": models.PlaybookSourceModeFresh,
		}).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.First(&playbook, "id = ?", playbookID).Error; err != nil {
			t.Fatal(err)
		}
		item.OrganizationID, item.Kind, item.Status = project.OrganizationID, models.WorkItemPlaybookSnapshot, models.WorkItemStatusCompleted
		item.PlaybookID, item.PlaybookSnapshotSource = &playbookID, playbook.SnapshotSource()
		if err := f.db.Create(item).Error; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		upload.PlaybookID, upload.WorkItemID, upload.Attempt, upload.Sequence = playbookID, item.ID, 1, 1
		upload.Commit, upload.SHA256, upload.SizeBytes, upload.StoredAt = "published", strings.Repeat("b", 64), 7, &now
		if err := f.db.Create(upload).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Model(&playbook).Updates(map[string]any{
			"published_snapshot_id": upload.ID, "published_snapshot_source": playbook.SnapshotSource(),
			"published_snapshot_sequence": 1, "last_snapshot_sequence": 1,
		}).Error; err != nil {
			t.Fatal(err)
		}

		code, body := f.call(t, http.MethodPost, path, document(t, models.PlaybookSourceModeCached))
		created := createdResource(t, code, body)
		if got := created.Attributes["source-mode"]; got != models.PlaybookSourceModeCached {
			t.Errorf("job source-mode = %v, want cached", got)
		}
		var job models.AnsibleJob
		if err := f.db.First(&job, "id = ?", created.ID).Error; err != nil {
			t.Fatal(err)
		}
		if job.PlaybookCaptureWorkItemID != "" || job.PlaybookSnapshotUploadID == nil || *job.PlaybookSnapshotUploadID != upload.ID {
			t.Errorf("a cached job must reuse the published snapshot: capture %q, upload %v", job.PlaybookCaptureWorkItemID, job.PlaybookSnapshotUploadID)
		}
	})
}
