// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// An Azure DevOps pull-request run whose configuration is still being captured gets a pending
// status on its pull request, and a failed one once the capture fails (#938, AC-20). The status
// poster runs against a faked Azure DevOps API: Go's default transport records what it is asked
// to send.

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

type adoStatusPost struct {
	path, auth, state, description string
}

// recordingTransport answers every request with 200 and records the Azure DevOps status posts.
type recordingTransport struct {
	mu    sync.Mutex
	posts []adoStatusPost
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body struct {
		State       string `json:"state"`
		Description string `json:"description"`
	}
	if req.Body != nil {
		data, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(data, &body)
	}
	r.mu.Lock()
	r.posts = append(r.posts, adoStatusPost{path: req.URL.Host + req.URL.Path, auth: req.Header.Get("Authorization"), state: body.State, description: body.Description})
	r.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(`{"id":1}`))), Header: http.Header{}, Request: req}, nil
}

func TestPRStatus_AzureDevOpsFollowsTheCapture(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	verified := time.Now()
	org := &models.Organization{ID: uuid.New(), Name: "adostatus-" + sfx}
	proj := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "adostatus-" + sfx}
	conn := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccessToken: "ado-token-of-x", AccountName: "adoorg-" + sfx, AccountVerifiedAt: &verified}
	ws := &models.Workspace{ProjectID: proj.ID, Name: "adostatus-" + sfx, ExecutionMode: "remote", VCSConnectionID: &conn.ID, VCSRepository: "infra/network", VCSBranch: "main", SpeculativeEnabled: true}
	for _, obj := range []any{org, proj, conn, ws} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatal(err)
		}
	}
	cv := &models.ConfigurationVersion{
		WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs", Speculative: true,
		CommitHash: "abcdefabcdefabcdefabcdefabcdefabcdefabcd", FetchRef: "refs/heads/feature", PRNumber: 7, SourceBranch: "feature",
	}
	if err := db.Create(cv).Error; err != nil {
		t.Fatal(err)
	}
	run := &models.Run{WorkspaceID: ws.ID, ConfigurationVersionID: &cv.ID, Status: models.RunStatusPending, Operation: models.RunOperationPlanOnly}
	if err := db.Create(run).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Where("id = ?", run.ID).Delete(&models.Run{})
		db.Where("id = ?", cv.ID).Delete(&models.ConfigurationVersion{})
		db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		db.Where("id = ?", conn.ID).Delete(&models.VCSConnection{})
		db.Where("id = ?", proj.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
	})

	rec := &recordingTransport{}
	saved := http.DefaultTransport
	http.DefaultTransport = rec
	t.Cleanup(func() { http.DefaultTransport = saved })

	runRepo := repository.NewRunRepository(db)
	post := func() {
		t.Helper()
		var current models.Run
		if err := db.First(&current, "id = ?", run.ID).Error; err != nil {
			t.Fatal(err)
		}
		if err := updatePRStatusCheck(context.Background(), &repository.PRStatusRun{Run: current}, runRepo, repository.NewWorkspaceRepository(db),
			repository.NewConfigurationVersionRepository(db), repository.NewVCSConnectionRepository(db),
			nil, vcs.NewAzureDevOpsStatusService(nil, nil), nil); err != nil {
			t.Fatal(err)
		}
	}
	wantPath := "dev.azure.com/" + conn.AccountName + "/infra/_apis/git/repositories/network/pullRequests/7/statuses"
	last := func() adoStatusPost {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.posts) == 0 {
			return adoStatusPost{}
		}
		return rec.posts[len(rec.posts)-1]
	}

	// While the capture is pending, the pull request shows a pending status.
	post()
	got := last()
	if got.path != wantPath || got.auth != "Bearer ado-token-of-x" || got.state != "pending" {
		t.Fatalf("pending capture posted %+v, want pending to %s with the workspace's connection", got, wantPath)
	}

	// A failed capture errors the version and the run; the pull request shows the failure.
	if err := db.Model(&models.ConfigurationVersion{}).Where("id = ?", cv.ID).Update("status", models.ConfigurationVersionStatusErrored).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&models.Run{}).Where("id = ?", run.ID).Updates(map[string]any{"status": models.RunStatusErrored, "error_message": "capturing the configuration from VCS failed"}).Error; err != nil {
		t.Fatal(err)
	}
	post()
	got = last()
	if got.path != wantPath || (got.state != "failed" && got.state != "error") {
		t.Errorf("failed capture posted %+v, want a failed or error status to %s", got, wantPath)
	}
	if n := len(rec.posts); n != 2 {
		t.Errorf("%d status posts, want 2 (pending, then failed)", n)
	}
}

func TestPRStatusPollIsolatesUnreadablePlan(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	create := func(row any, id func() any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Where("id = ?", id()).Delete(row).Error; err != nil {
				t.Error(err)
			}
		})
	}
	suffix := uuid.NewString()[:8]
	org := &models.Organization{Name: "status-poll-" + suffix}
	create(org, func() any { return org.ID })
	t.Cleanup(func() {
		if err := db.Where("organization_id = ?", org.ID).Delete(&models.AgentPool{}).Error; err != nil {
			t.Error(err)
		}
	})
	project := &models.Project{OrganizationID: org.ID, Name: "status-poll"}
	create(project, func() any { return project.ID })
	verified := time.Now()
	conn := &models.VCSConnection{OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccessToken: "test-token", AccountName: "test-account", AccountVerifiedAt: &verified}
	create(conn, func() any { return conn.ID })

	commit := uuid.New().String()
	seed := func(pr int) *models.Run {
		t.Helper()
		workspace := &models.Workspace{ProjectID: project.ID, Name: fmt.Sprintf("status-poll-%d", pr), VCSConnectionID: &conn.ID, VCSRepository: "infra/network"}
		create(workspace, func() any { return workspace.ID })
		cv := &models.ConfigurationVersion{WorkspaceID: workspace.ID, Speculative: true, CommitHash: commit, PRNumber: pr}
		create(cv, func() any { return cv.ID })
		run := &models.Run{WorkspaceID: workspace.ID, ConfigurationVersionID: &cv.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanOnly}
		create(run, func() any { return run.ID })
		return run
	}
	readable := seed(7)
	unreadable := seed(8)
	setPlan := func(run *models.Run, stored string) {
		t.Helper()
		if err := db.Exec("UPDATE runs SET plan_output = CAST(? AS jsonb) WHERE id = ?", stored, run.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	const plan = `{"AddCount":3,"ChangeCount":1,"DestroyCount":2}`
	corrupt := fmt.Sprintf(`{%q:"invalid-sealed-fixture"}`, models.PlanOutputSealedKey)
	setPlan(readable, plan)
	setPlan(unreadable, corrupt)

	rec := &recordingTransport{}
	originalTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = originalTransport })
	http.DefaultTransport = rec

	runRepo := repository.NewRunRepository(db.Where("runs.id IN ?", []string{readable.ID, unreadable.ID}).Session(&gorm.Session{}))
	pollStatus := func() error {
		return updatePRStatusChecks(t.Context(), runRepo, repository.NewWorkspaceRepository(db),
			repository.NewConfigurationVersionRepository(db), repository.NewVCSConnectionRepository(db),
			nil, vcs.NewAzureDevOpsStatusService(nil, nil), nil)
	}
	poll := func() {
		t.Helper()
		if err := pollStatus(); err != nil {
			t.Fatal(err)
		}
	}
	wantPost := func(pr int, state, description string) {
		t.Helper()
		path := fmt.Sprintf("dev.azure.com/test-account/infra/_apis/git/repositories/network/pullRequests/%d/statuses", pr)
		for _, post := range rec.posts {
			if post == (adoStatusPost{path: path, auth: "Bearer test-token", state: state, description: description}) {
				return
			}
		}
		t.Errorf("missing %s status for PR %d with description %q, got %+v", state, pr, description, rec.posts)
	}
	poll()
	wantPost(7, "succeeded", "planned: +3, ~1, -2")
	wantPost(8, "error", "Unable to check Terraform plan")
	poll()
	if len(rec.posts) != 2 {
		t.Fatalf("got %d posts after repeated poll, want 2", len(rec.posts))
	}

	setPlan(unreadable, plan)
	rec.posts = nil
	poll()
	wantPost(8, "succeeded", "planned: +3, ~1, -2")
	if len(rec.posts) != 1 {
		t.Fatalf("got %d recovery posts, want 1", len(rec.posts))
	}

	if err := db.Model(org).Update("aggregated_commit_status_enabled", true).Error; err != nil {
		t.Fatal(err)
	}
	setPlan(unreadable, corrupt)
	rec.posts = nil
	poll()
	wantPost(8, "error", "Unable to check 1 of 2 workspace plans")
	poll()
	if len(rec.posts) != 1 {
		t.Fatalf("got %d aggregate posts after repeated poll, want 1", len(rec.posts))
	}

	if err := db.Model(readable).Update("status", models.RunStatusErrored).Error; err != nil {
		t.Fatal(err)
	}
	rec.posts = nil
	poll()
	wantPost(7, "failed", "1 of 2 workspace plans failed, 1 unavailable")

	if err := db.Model(readable).Update("status", models.RunStatusPlanned).Error; err != nil {
		t.Fatal(err)
	}
	setPlan(unreadable, plan)
	rec.posts = nil
	poll()
	wantPost(8, "succeeded", "All 2 workspace plans passed")

	t.Run("aggregate lookup error leaves other commits updating", func(t *testing.T) {
		otherCommit := uuid.NewString()
		if err := db.Model(&models.ConfigurationVersion{}).Where("id = ?", *readable.ConfigurationVersionID).
			Update("commit_hash", otherCommit).Error; err != nil {
			t.Fatal(err)
		}
		// Put the failing commit first and give both runs a status update to post.
		now := time.Now()
		for i, run := range []*models.Run{readable, unreadable} {
			if err := db.Model(run).Updates(map[string]any{
				"last_commit_status_state": "",
				"updated_at":               now.Add(time.Duration(i) * time.Second),
			}).Error; err != nil {
				t.Fatal(err)
			}
		}
		lookupErr := errors.New("aggregate lookup failed")
		queries := db.Callback().Query()
		const callback = "test:fail_selected_aggregate_lookup"
		if err := queries.After("gorm:query").Register(callback, func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "projects.organization_id =") &&
				slices.Contains(tx.Statement.Vars, any(commit)) {
				_ = tx.AddError(lookupErr)
			}
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := queries.Remove(callback); err != nil {
				t.Error(err)
			}
		})

		rec.posts = nil
		if err := pollStatus(); !errors.Is(err, lookupErr) {
			t.Errorf("poll error = %v, want %v", err, lookupErr)
		}
		if len(rec.posts) != 1 {
			t.Fatalf("got %d posts, want one from the independent commit", len(rec.posts))
		}
		wantPost(7, "succeeded", "All 1 workspace plans passed")
	})
}
