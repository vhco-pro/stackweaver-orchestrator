// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A template launch may name `source-mode` for its one job (#725) when the template's playbook has
// a VCS source. A fresh launch of a playbook kept cached captures the branch head and publishes it
// as the snapshot every later cached job runs, which is what a playbook sync does, so it needs the
// sync's permission (playbook write) on top of job execute. A cached launch, or a fresh launch of
// a playbook that is already fresh, needs no more than job execute. A mode
// other than the playbook's also needs the template's ask-source-mode-on-launch, as the other launch
// values need theirs (#1118).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

func TestLaunchFromTemplate_SourceModeOnAVCSPlaybook(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	db := f.db
	templateID := uuid.MustParse(f.templateID)
	var template models.AnsibleJobTemplate
	if err := db.First(&template, "id = ?", templateID).Error; err != nil {
		t.Fatal(err)
	}
	var project models.Project
	if err := db.First(&project, "id = ?", template.ProjectID).Error; err != nil {
		t.Fatal(err)
	}
	orgID := project.OrganizationID
	sfx := uuid.NewString()[:8]

	// A member whose team may run jobs in the organization but not manage playbooks.
	operator := &models.User{ID: uuid.New(), ZitadelSubject: "ans-op-" + sfx, Email: "ans-op-" + sfx + "@test.local"}
	operators := &models.Team{ID: uuid.New(), OrganizationID: orgID, Name: "operators-" + sfx}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: orgID, Provider: models.VCSProviderGitHub, InstallationID: "4242", AccountName: "srcmode-" + sfx}
	// Registered before any write below and after the fixture's cleanup, so it runs first and
	// removes whatever the setup managed to create.
	t.Cleanup(func() {
		steps := []*gorm.DB{
			db.Where("template_id = ?", templateID).Delete(&models.AnsibleJob{}),
			db.Model(&models.AnsiblePlaybook{}).Where("id = ?", template.PlaybookID).Updates(map[string]any{
				"published_snapshot_id": nil, "vcs_connection_id": nil,
			}),
			db.Where("playbook_id = ?", template.PlaybookID).Delete(&models.PlaybookSnapshotUpload{}),
			db.Where("organization_id = ?", orgID).Delete(&models.WorkItem{}),
			db.Where("organization_id = ? AND kind = ?", orgID, models.AgentPoolKindHosted).Delete(&models.AgentPool{}),
			db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{}),
			db.Where("team_id = ?", operators.ID).Delete(&models.TeamOrganizationAccess{}),
			db.Where("team_id = ?", operators.ID).Delete(&models.TeamMember{}),
			db.Where("id = ?", operators.ID).Delete(&models.Team{}),
			db.Where("user_id = ?", operator.ID).Delete(&models.OrganizationMember{}),
			db.Where("id = ?", operator.ID).Delete(&models.User{}),
		}
		for _, step := range steps {
			if step.Error != nil {
				t.Errorf("cleaning up: %v", step.Error)
			}
		}
	})
	seed := []any{
		operator, operators, conn,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgID, UserID: operator.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: operators.ID, UserID: operator.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: operators.ID, ManageAnsibleJobs: true},
	}
	var hosted int64
	if err := db.Model(&models.AgentPool{}).Where("organization_id = ? AND kind = ?", orgID, models.AgentPoolKindHosted).Count(&hosted).Error; err != nil {
		t.Fatal(err)
	}
	if hosted == 0 {
		seed = append(seed, models.NewHostedPool(orgID))
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}

	// The template's playbook gets a VCS source and a published snapshot captured from it.
	playbook := models.AnsiblePlaybook{ID: template.PlaybookID}
	if err := db.Model(&playbook).Updates(map[string]any{
		"vcs_connection_id": conn.ID, "vcs_repository": "acme/playbooks", "vcs_branch": "main",
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&playbook, "id = ?", playbook.ID).Error; err != nil {
		t.Fatal(err)
	}
	item := &models.WorkItem{
		ID: "wi-" + uuid.NewString(), OrganizationID: orgID, Kind: models.WorkItemPlaybookSnapshot,
		Status: models.WorkItemStatusCompleted, PlaybookID: &playbook.ID, PlaybookSnapshotSource: playbook.SnapshotSource(),
	}
	if err := db.Create(item).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	upload := &models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: item.ID, Attempt: 1, Sequence: 1,
		Commit: "published", SHA256: strings.Repeat("b", 64), SizeBytes: 7, StoredAt: &now,
	}
	if err := db.Create(upload).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&playbook).Updates(map[string]any{
		"published_snapshot_id": upload.ID, "published_snapshot_source": playbook.SnapshotSource(),
		"published_snapshot_sequence": 1, "last_snapshot_sequence": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&template).Updates(map[string]any{"allow_simultaneous": true, "ask_source_mode_on_launch": true}).Error; err != nil {
		t.Fatal(err)
	}

	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	templateRepo := repository.NewAnsibleJobTemplateRepository(db)
	jobService := ansiblesvc.NewJobService(
		repository.NewAnsibleJobRepository(db), repository.NewAnsiblePlaybookRepository(db),
		f.inventoryRepo, templateRepo, projectRepo, nil,
	)
	items := ansiblesvc.NewWorkItemService(db, nil)
	items.SetSyncTimeout(900)
	jobService.SetWorkItems(items)
	h := NewJobHandler(jobService, projectRepo, orgRepo, templateRepo,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo))
	router := storedAsSentRouter()
	router.POST("/api/v2/ansible/job-templates/:id/launch", h.LaunchFromTemplate)
	router.POST("/api/v2/ansible/jobs/:id/actions/relaunch", h.Relaunch)
	router.POST("/api/v2/organizations/:name/ansible/jobs", h.LaunchByOrganization)
	launchPath := "/api/v2/ansible/job-templates/" + f.templateID + "/launch"

	setMode := func(t *testing.T, mode string) {
		t.Helper()
		if err := db.Model(&models.AnsiblePlaybook{}).Where("id = ?", playbook.ID).Update("source_mode", mode).Error; err != nil {
			t.Fatal(err)
		}
	}
	jobs := func(t *testing.T) int64 {
		t.Helper()
		var n int64
		if err := db.Model(&models.AnsibleJob{}).Where("template_id = ?", templateID).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	launch := func(t *testing.T, caller uuid.UUID, mode string) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": "ansible-jobs", "attributes": map[string]any{"source-mode": mode}}})
		if err != nil {
			t.Fatal(err)
		}
		return storedAsSentCall(t, router, http.MethodPost, launchPath, caller, string(raw))
	}
	// launched decodes a 201 and returns the job as stored.
	launched := func(t *testing.T, code int, body []byte) (string, models.AnsibleJob) {
		t.Helper()
		if code != http.StatusCreated {
			t.Fatalf("launch = %d, want 201 (%s)", code, body)
		}
		var created struct {
			Data storedAsSentResource `json:"data"`
		}
		if err := json.Unmarshal(body, &created); err != nil {
			t.Fatalf("decoding the launch: %v\n%s", err, body)
		}
		var job models.AnsibleJob
		if err := db.First(&job, "id = ?", created.Data.ID).Error; err != nil {
			t.Fatal(err)
		}
		mode, _ := created.Data.Attributes["source-mode"].(string)
		return mode, job
	}

	t.Run("an operator who may not sync the playbook cannot run it fresh", func(t *testing.T) {
		setMode(t, models.PlaybookSourceModeCached)
		before := jobs(t)
		code, body := launch(t, operator.ID, models.PlaybookSourceModeFresh)
		if code != http.StatusForbidden || !strings.Contains(string(body), "permission to sync the playbook") {
			t.Fatalf("launch = %d %s, want 403 naming the sync permission", code, body)
		}
		assertPointers(t, "the refused launch", body, "/data/attributes/source-mode")
		if after := jobs(t); after != before {
			t.Errorf("a refused launch stored %d job(s)", after-before)
		}
		var stored models.AnsiblePlaybook
		if err := db.First(&stored, "id = ?", playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.PublishedSnapshotID == nil || *stored.PublishedSnapshotID != upload.ID || stored.LastSnapshotSequence != 1 {
			t.Errorf("a refused launch requested a capture: published %v, last sequence %d", stored.PublishedSnapshotID, stored.LastSnapshotSequence)
		}
	})

	t.Run("an operator runs the published snapshot of a fresh playbook with cached", func(t *testing.T) {
		setMode(t, models.PlaybookSourceModeFresh)
		code, body := launch(t, operator.ID, models.PlaybookSourceModeCached)
		mode, job := launched(t, code, body)
		if mode != models.PlaybookSourceModeCached || job.PlaybookSnapshotMode != models.PlaybookSourceModeCached {
			t.Errorf("job source-mode = %q (stored %q), want cached", mode, job.PlaybookSnapshotMode)
		}
		if job.PlaybookCaptureWorkItemID != "" || job.PlaybookSnapshotUploadID == nil || *job.PlaybookSnapshotUploadID != upload.ID {
			t.Errorf("a cached job must reuse the published snapshot: capture %q, upload %v", job.PlaybookCaptureWorkItemID, job.PlaybookSnapshotUploadID)
		}
	})

	t.Run("an operator may run a fresh playbook fresh", func(t *testing.T) {
		setMode(t, models.PlaybookSourceModeFresh)
		code, body := launch(t, operator.ID, models.PlaybookSourceModeFresh)
		mode, job := launched(t, code, body)
		if mode != models.PlaybookSourceModeFresh || job.PlaybookCaptureWorkItemID == "" {
			t.Errorf("job source-mode = %q, capture %q, want fresh with its own capture", mode, job.PlaybookCaptureWorkItemID)
		}
	})

	t.Run("an owner runs a cached playbook fresh and the playbook stays cached", func(t *testing.T) {
		setMode(t, models.PlaybookSourceModeCached)
		code, body := launch(t, f.owner.ID, models.PlaybookSourceModeFresh)
		mode, job := launched(t, code, body)
		if mode != models.PlaybookSourceModeFresh || job.PlaybookCaptureWorkItemID == "" || job.PlaybookSnapshotUploadID != nil {
			t.Errorf("job source-mode = %q, capture %q, upload %v, want fresh with its own capture",
				mode, job.PlaybookCaptureWorkItemID, job.PlaybookSnapshotUploadID)
		}
		var stored models.AnsiblePlaybook
		if err := db.First(&stored, "id = ?", playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		if stored.SourceMode != models.PlaybookSourceModeCached {
			t.Errorf("the launch changed the playbook's source mode to %q", stored.SourceMode)
		}
	})
	t.Run("a relaunch of a fresh run needs what the launch needed", func(t *testing.T) {
		setMode(t, models.PlaybookSourceModeCached)
		code, body := launch(t, f.owner.ID, models.PlaybookSourceModeFresh)
		_, job := launched(t, code, body)
		relaunchPath := "/api/v2/ansible/jobs/" + job.ID.String() + "/actions/relaunch"
		before := jobs(t)
		code, body = storedAsSentCall(t, router, http.MethodPost, relaunchPath, operator.ID, "")
		if code != http.StatusForbidden || !strings.Contains(string(body), "permission to sync the playbook") {
			t.Fatalf("the operator's relaunch = %d %s, want 403 naming the sync permission", code, body)
		}
		assertPointers(t, "the refused relaunch", body, "")
		if after := jobs(t); after != before {
			t.Errorf("a refused relaunch stored %d job(s)", after-before)
		}
		code, body = storedAsSentCall(t, router, http.MethodPost, relaunchPath, f.owner.ID, "")
		if mode, _ := launched(t, code, body); mode != models.PlaybookSourceModeFresh {
			t.Errorf("the owner's relaunch has source-mode %q, want the original's", mode)
		}
	})

	t.Run("a template that does not prompt for it", func(t *testing.T) {
		if err := db.Model(&template).Update("ask_source_mode_on_launch", false).Error; err != nil {
			t.Fatal(err)
		}
		setMode(t, models.PlaybookSourceModeFresh)
		before := jobs(t)
		code, body := launch(t, f.owner.ID, models.PlaybookSourceModeCached)
		assertPromptRefused(t, "an unprompted mode", code, body, http.StatusBadRequest, "source-mode needs ask-source-mode-on-launch")
		assertPointers(t, "an unprompted mode", body, "/data/attributes/source-mode")
		if after := jobs(t); after != before {
			t.Errorf("a refused launch stored %d job(s)", after-before)
		}
		// A caller who may not read the template gets one answer for both modes, which tells nothing of the
		// playbook's own.
		setMode(t, models.PlaybookSourceModeCached)
		for _, mode := range []string{models.PlaybookSourceModeFresh, models.PlaybookSourceModeCached} {
			code, body = launch(t, operator.ID, mode)
			assertPromptRefused(t, mode+" from a caller who may not read the template", code, body, http.StatusBadRequest, "source-mode needs ask-source-mode-on-launch")
		}
		readTemplates := func(read bool) {
			t.Helper()
			if err := db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", operators.ID).Update("read_ansible_job_templates", read).Error; err != nil {
				t.Fatal(err)
			}
		}
		readTemplates(true)
		defer readTemplates(false)
		// The permission comes first, as for the other launch values.
		code, body = launch(t, operator.ID, models.PlaybookSourceModeFresh)
		assertStatus(t, "a launch both rules refuse", code, body, http.StatusForbidden)
		// The playbook's own mode is no change.
		code, body = launch(t, operator.ID, models.PlaybookSourceModeCached)
		assertStatus(t, "the playbook's own mode", code, body, http.StatusCreated)
	})
	t.Run("a launch without a template needs the sync permission to run a cached playbook fresh", func(t *testing.T) {
		if err := db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", operators.ID).Updates(map[string]any{
			"manage_ansible_job_templates": true, "read_ansible_playbooks": true, "read_ansible_inventories": true,
		}).Error; err != nil {
			t.Fatal(err)
		}
		var org models.Organization
		if err := db.First(&org, "id = ?", orgID).Error; err != nil {
			t.Fatal(err)
		}
		path := "/api/v2/organizations/" + org.Name + "/ansible/jobs"
		direct := func(t *testing.T, caller uuid.UUID) (int, []byte) {
			t.Helper()
			return storedAsSentCall(t, router, http.MethodPost, path, caller, neighbourDocument(t, "ansible-jobs",
				map[string]any{"name": "direct-" + sfx, "source-mode": models.PlaybookSourceModeFresh},
				map[string]string{"playbook": playbook.ID.String(), "inventory": f.inventoryID}, nil))
		}
		stored := func(t *testing.T) int64 {
			t.Helper()
			var n int64
			if err := db.Model(&models.AnsibleJob{}).Where("project_id = ? AND name = ?", template.ProjectID, "direct-"+sfx).Count(&n).Error; err != nil {
				t.Fatal(err)
			}
			return n
		}
		t.Cleanup(func() {
			if err := db.Where("project_id = ? AND name = ?", template.ProjectID, "direct-"+sfx).Delete(&models.AnsibleJob{}).Error; err != nil {
				t.Errorf("cleaning up: %v", err)
			}
		})
		setMode(t, models.PlaybookSourceModeCached)
		code, body := direct(t, operator.ID)
		if code != http.StatusForbidden || !strings.Contains(string(body), "permission to sync the playbook") {
			t.Fatalf("the operator's launch = %d %s, want 403 naming the sync permission", code, body)
		}
		assertPointers(t, "the refused launch", body, "/data/attributes/source-mode")
		if n := stored(t); n != 0 {
			t.Errorf("a refused launch stored %d job(s)", n)
		}
		code, body = direct(t, f.owner.ID)
		if mode, job := launched(t, code, body); mode != models.PlaybookSourceModeFresh || job.PlaybookCaptureWorkItemID == "" {
			t.Errorf("the owner's job source-mode = %q, capture %q, want fresh with its own capture", mode, job.PlaybookCaptureWorkItemID)
		}
		setMode(t, models.PlaybookSourceModeFresh)
		code, body = direct(t, operator.ID)
		if mode, _ := launched(t, code, body); mode != models.PlaybookSourceModeFresh {
			t.Errorf("the operator's launch of a fresh playbook has source-mode %q, want fresh", mode)
		}
	})

	// The caller may sync both playbooks, so a 403 would name a right that is not missing.
	t.Run("a template pointed at another playbook meanwhile answers a conflict", func(t *testing.T) {
		other := &models.AnsiblePlaybook{
			ID: uuid.New(), ProjectID: template.ProjectID, Name: "repointed-" + sfx, PlaybookPath: "site.yml",
			VCSConnectionID: &conn.ID, VCSRepository: "acme/playbooks", VCSBranch: "main",
		}
		if err := db.Create(other).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", templateID).Update("playbook_id", playbook.ID)
			if err := db.Delete(&models.AnsiblePlaybook{}, "id = ?", other.ID).Error; err != nil {
				t.Errorf("cleaning up: %v", err)
			}
		})
		if err := db.Model(&template).Update("ask_source_mode_on_launch", true).Error; err != nil {
			t.Fatal(err)
		}
		setMode(t, models.PlaybookSourceModeCached)
		before := jobs(t)

		// The held playbook makes the launch wait after it read the template; the edit commits then.
		edit := db.Begin()
		defer edit.Rollback()
		var holder int
		if err := edit.Raw("SELECT pg_backend_pid()").Scan(&holder).Error; err != nil {
			t.Fatal(err)
		}
		if err := edit.Exec("SELECT id FROM ansible_playbooks WHERE id = ? FOR UPDATE", playbook.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := edit.Model(&models.AnsibleJobTemplate{}).Where("id = ?", templateID).Update("playbook_id", other.ID).Error; err != nil {
			t.Fatal(err)
		}
		type answer struct {
			code int
			body []byte
		}
		done := make(chan answer, 1)
		go func() {
			code, body := launch(t, f.owner.ID, models.PlaybookSourceModeFresh)
			done <- answer{code, body}
		}()
		deadline := time.Now().Add(20 * time.Second)
		for waiting := int64(0); waiting == 0; {
			select {
			case got := <-done:
				t.Fatalf("the launch ended without waiting for the edit: %d %s", got.code, got.body)
			case <-time.After(20 * time.Millisecond):
			}
			if time.Now().After(deadline) {
				t.Fatal("the launch did not reach the held playbook")
			}
			if err := db.Raw("SELECT count(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", holder).Scan(&waiting).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := edit.Commit().Error; err != nil {
			t.Fatal(err)
		}
		got := <-done
		if got.code != http.StatusConflict || !strings.Contains(string(got.body), "Launch it again") {
			t.Fatalf("launch = %d %s, want 409 asking to launch again", got.code, got.body)
		}
		if after := jobs(t); after != before {
			t.Errorf("a refused launch stored %d job(s)", after-before)
		}
		code, body := launch(t, f.owner.ID, models.PlaybookSourceModeFresh)
		if _, job := launched(t, code, body); job.PlaybookID == nil || *job.PlaybookID != other.ID {
			t.Errorf("the repeated launch runs playbook %v, want the template's new one", job.PlaybookID)
		}
	})
}

// A job template says which source mode a launch runs when it names none, and null when a launch takes
// none (#725). Whoever may launch the template can read it there without read access to its playbook.
func TestJobTemplate_PlaybookSourceMode(t *testing.T) {
	f := setupNeighbourScope(t)
	var project models.Project
	if err := f.db.First(&project, "id = ?", f.projectID).Error; err != nil {
		t.Fatal(err)
	}
	conn := &models.VCSConnection{
		ID: uuid.New(), OrganizationID: project.OrganizationID, Provider: models.VCSProviderGitHub,
		InstallationID: "4242", AccountName: "srcmode-" + uuid.NewString()[:8],
	}
	set := func(t *testing.T, columns map[string]any) {
		t.Helper()
		if err := f.db.Model(&models.AnsiblePlaybook{}).Where("id = ?", f.playbook).Updates(columns).Error; err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		set(t, map[string]any{"vcs_connection_id": nil, "vcs_repository": ""})
		if err := f.db.Delete(&models.VCSConnection{}, "id = ?", conn.ID).Error; err != nil {
			t.Errorf("cleaning up: %v", err)
		}
	})
	if err := f.db.Create(conn).Error; err != nil {
		t.Fatal(err)
	}
	orgTemplates, template, _ := f.templateWrites()
	want := func(t *testing.T, what string, code int, body []byte, status int, mode any) {
		t.Helper()
		assertStatus(t, what, code, body, status)
		var doc struct {
			Data storedAsSentResource `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if got, present := doc.Data.Attributes["playbook-source-mode"]; !present || got != mode {
			t.Errorf("%s has playbook-source-mode %v (present %t), want %v", what, got, present, mode)
		}
	}
	fromRepository := map[string]any{"vcs_connection_id": conn.ID, "vcs_repository": "acme/playbooks", "vcs_branch": "main"}

	for _, tc := range []struct {
		name    string
		columns map[string]any
		mode    any
	}{
		{"a playbook without a repository", map[string]any{"vcs_connection_id": nil, "vcs_repository": ""}, nil},
		{"a cached playbook", fromRepository, models.PlaybookSourceModeCached},
		{"a fresh playbook", map[string]any{"source_mode": models.PlaybookSourceModeFresh}, models.PlaybookSourceModeFresh},
		{"a playbook whose connection was detached", map[string]any{"vcs_connection_id": nil}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set(t, tc.columns)
			code, body := f.call(t, http.MethodGet, template, "")
			want(t, "the read", code, body, http.StatusOK, tc.mode)
			code, body = f.call(t, http.MethodPatch, template, neighbourDocument(t, "ansible-job-templates", map[string]any{"description": tc.name}, nil, nil))
			want(t, "the update", code, body, http.StatusOK, tc.mode)
			code, body = f.call(t, http.MethodPost, orgTemplates, neighbourDocument(t, "ansible-job-templates", neighbourName(), f.own("", ""), nil))
			want(t, "the create", code, body, http.StatusCreated, tc.mode)
		})
	}
}
