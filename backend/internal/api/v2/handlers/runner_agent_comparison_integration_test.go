// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

const comparisonFixtureToken = "private-comparison-fixture-token"

type comparisonFixture struct {
	row    models.VCSComparison
	target models.VCSPollTarget
	cp     models.VCSRefCheckpoint
	item   *models.WorkItem
}

func (f *workItemRunnerFixture) newComparison(t *testing.T, conn *models.VCSConnection) comparisonFixture {
	t.Helper()
	pb := f.storedPlaybookNaming(t, playbookSpec{}, conn)
	x := comparisonFixture{
		target: models.VCSPollTarget{OrganizationID: f.orgA, VCSConnectionID: conn.ID, Repository: pb.VCSRepository, NextPollAt: time.Now()},
		cp:     models.VCSRefCheckpoint{Branch: pb.VCSBranch, Commit: strings.Repeat("a", 40), Dispatched: true},
		row: models.VCSComparison{
			OrganizationID: f.orgA, Status: models.VCSComparisonPending,
			BaseCommit: strings.Repeat("a", 40), HeadCommit: strings.Repeat("b", 40), RequestedAt: time.Now(),
		},
	}
	// In one transaction, so a poll test's reconcile on this database adds no checkpoint in between. The
	// reconcile may have added the playbook's target already, or do so meanwhile: this one replaces it.
	create := func() error {
		return f.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Delete(&models.VCSPollTarget{}, "vcs_connection_id = ? AND repository = ?", conn.ID, x.target.Repository).Error; err != nil {
				return err
			}
			if err := tx.Create(&x.target).Error; err != nil {
				return err
			}
			x.cp.TargetID = x.target.ID
			return tx.Create(&x.cp).Error
		})
	}
	err := create()
	for range 5 {
		if err == nil || !strings.Contains(err.Error(), "idx_vcs_poll_targets_connection_repository") {
			break
		}
		err = create()
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.VCSPollTarget{}, "id = ?", x.target.ID) })
	x.row.CheckpointID = x.cp.ID
	if err := f.db.Create(&x.row).Error; err != nil {
		t.Fatal(err)
	}
	effect := models.VCSComparisonEffect{ComparisonID: x.row.ID, ResourceType: "playbook", ResourceID: pb.ID.String()}
	if err := f.db.Create(&effect).Error; err != nil {
		t.Fatal(err)
	}
	pool, _, err := repository.HostedPoolOf(f.db, f.orgA)
	if err != nil {
		t.Fatal(err)
	}
	x.item = &models.WorkItem{
		OrganizationID: f.orgA, Kind: models.WorkItemRepositoryComparison, ComparisonID: &x.row.ID,
		AgentPoolID: &pool, QueuedAt: &x.row.RequestedAt, ImageLevel: ansible.ImageLevelPlatform, TimeoutSeconds: 720,
	}
	if err := f.db.Create(x.item).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.WorkItem{}, "id = ?", x.item.ID) })
	if err := f.db.Model(&x.row).Update("work_item_id", x.item.ID).Error; err != nil {
		t.Fatal(err)
	}
	return x
}

func TestGenericGitComparisonHandout(t *testing.T) {
	f := setupWorkItemRunner(t)
	runner := f.hostedRunner(t)
	f.allowStoredOnOrgA(t, true)
	for _, name := range []string{"hosted", "agent pool", "foreign connection", "limited connection", "allowed project", "no tracking resource", "deleted project", "moved checkpoint", "settled comparison", "unlinked item", "stale claim"} {
		t.Run(name, func(t *testing.T) {
			org := f.orgA
			if name == "foreign connection" {
				org = f.seedOtherConnection(t).OrganizationID
			}
			conn := f.genericGitConnection(t, org, models.GitAuthToken, comparisonFixtureToken)
			x := f.newComparison(t, conn)
			key := uuid.NewString()
			if name == "agent pool" {
				f.onPool(t, x.item)
				f.claim(t, "a1", x.item.ID, key)
			} else {
				f.claimHosted(t, runner, x.item, key)
			}
			var change error
			switch name {
			case "limited connection", "allowed project":
				change = f.db.Model(conn).UpdateColumn("organization_scoped", false).Error
				if change == nil && name == "allowed project" {
					change = f.db.Exec(`INSERT INTO vcs_connection_allowed_projects (vcs_connection_id, project_id)
						SELECT ?, b.project_id FROM ansible_playbooks b JOIN vcs_comparison_effects e ON e.resource_id = b.id::text
						WHERE e.comparison_id = ?`, conn.ID, x.row.ID).Error
				}
			case "no tracking resource":
				change = f.db.Where("comparison_id = ?", x.row.ID).Delete(&models.VCSComparisonEffect{}).Error
			case "deleted project":
				var project models.Project
				change = f.db.First(&project, `id = (SELECT b.project_id FROM ansible_playbooks b
					JOIN vcs_comparison_effects e ON e.resource_id = b.id::text WHERE e.comparison_id = ?)`, x.row.ID).Error
				if change == nil {
					dbtest.Retain(t, f.db, &project)
					defer func() {
						if err := f.db.Unscoped().Model(&project).UpdateColumn("deleted_at", nil).Error; err != nil {
							t.Error(err)
						}
					}()
				}
			case "moved checkpoint":
				change = f.db.Model(&x.cp).Update("commit", x.row.HeadCommit).Error
			case "settled comparison":
				change = f.db.Model(&x.row).Update("status", models.VCSComparisonDecided).Error
			case "unlinked item":
				change = f.db.Model(&x.row).Update("work_item_id", nil).Error
			case "stale claim":
				change = f.db.Model(x.item).Update("attempt", 2).Error
			}
			if change != nil {
				t.Fatal(change)
			}
			rec, art := f.artifacts(t, key, x.item.ID)
			if name == "hosted" || name == "allowed project" {
				if rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Token != comparisonFixtureToken || !art.Clone.CheckAddress ||
					art.Clone.Submodules || art.Clone.Branch != x.cp.Branch || art.Comparison == nil ||
					art.Comparison.BaseCommit != x.row.BaseCommit || art.Comparison.HeadCommit != x.row.HeadCommit {
					t.Fatalf("comparison artifacts did not include the guarded source and revisions, status %d", rec.Code)
				}
			} else if rec.Code != http.StatusForbidden || art.Clone != nil || strings.Contains(rec.Body.String(), comparisonFixtureToken) {
				t.Fatalf("comparison refusal = %d, want 403 without the source", rec.Code)
			}
			if name == "no tracking resource" || name == "deleted project" {
				// The refusal ends the item in this attempt: only pending items are offered and only active ones hold a slot.
				var item models.WorkItem
				if err := f.db.Take(&item, "id = ?", x.item.ID).Error; err != nil {
					t.Fatal(err)
				}
				if item.Status != models.WorkItemStatusFailed || item.ErrorMessage != comparisonHandoutRefusal || item.FinishedAt == nil {
					t.Errorf("refused item = %s, %q, finished %v, want failed with the refusal", item.Status, item.ErrorMessage, item.FinishedAt)
				}
				// The next pass settles the comparison itself, without waiting for its deadline.
				if err := repository.NewVCSPollRepository(f.db).Comparisons().DecideDue(t.Context(), &x.row, time.Now()); err != nil {
					t.Fatal(err)
				}
				var row models.VCSComparison
				if err := f.db.Take(&row, "id = ?", x.row.ID).Error; err != nil {
					t.Fatal(err)
				}
				if row.Status != models.VCSComparisonDecided || row.Result != models.VCSComparisonUnknown || row.Reason != "failed" {
					t.Errorf("comparison after the refusal = %s/%s/%s, want decided/unknown/failed", row.Status, row.Result, row.Reason)
				}
			}
		})
	}
}

func TestGenericGitComparisonReport(t *testing.T) {
	f := setupWorkItemRunner(t)
	runner := f.hostedRunner(t)
	for _, tc := range []struct {
		name, status, raw, result, reason string
	}{
		{"complete", "completed", `{"result":"complete","paths":["a\nb"," x "],"author":"Ada\u0000"}`, "complete", ""},
		{"unknown", "completed", `{"result":"unknown","reason":"host_key"}`, "unknown", "host_key"},
		{"failed", "failed", "null", "unknown", "failed"},
		{"missing", "completed", "null", "unknown", "invalid_report"},
		{"wrong type", "completed", `{"result":"complete","paths":123}`, "unknown", "invalid_report"},
		{"invalid UTF-8", "completed", "{\"result\":\"complete\",\"paths\":[\"\xff\"]}", "unknown", "invalid_report"},
		{"internal result", "completed", `{"result":"not_needed"}`, "unknown", "invalid_report"},
		{"internal reason", "completed", `{"result":"unknown","reason":"busy"}`, "unknown", "invalid_report"},
		{"reason on complete", "completed", `{"result":"complete","reason":"timeout"}`, "unknown", "invalid_report"},
		{"paths on unknown", "completed", `{"result":"unknown","reason":"timeout","paths":["path"]}`, "unknown", "invalid_report"},
		{"nul path", "completed", `{"result":"complete","paths":["a\u0000b"]}`, "unknown", "invalid_report"},
		{"empty path", "completed", `{"result":"complete","paths":[""]}`, "unknown", "invalid_report"},
		{"long path", "completed", `{"result":"complete","paths":["` + strings.Repeat("a", 4097) + `"]}`, "unknown", "invalid_report"},
		{"list bytes", "completed", `{"result":"complete","paths":[` + strings.Repeat(`"`+strings.Repeat("a", 4096)+`",`, 256) + `"overflow"]}`, "unknown", "invalid_report"},
		{"path count", "completed", `{"result":"complete","paths":[` + strings.Repeat(`"a",`, 10000) + `"b"]}`, "unknown", "invalid_report"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := f.genericGitConnection(t, f.orgA, models.GitAuthToken, comparisonFixtureToken)
			x := f.newComparison(t, conn)
			key := uuid.NewString()
			f.claimHosted(t, runner, x.item, key)
			path := "/api/v2/runner/jobs/" + x.item.ID + "/complete"
			report := fmt.Sprintf(`{"runner_id":"%s","status":"%s","work_result":{"comparison":%s}}`, runner.ID, tc.status, tc.raw)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(report))
			req.Header.Set("X-Test-Key", key)
			rec := httptest.NewRecorder()
			f.r.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("completion = %d %s", rec.Code, rec.Body.String())
			}
			var got models.VCSComparison
			if err := f.db.Take(&got, "id = ?", x.row.ID).Error; err != nil {
				t.Fatal(err)
			}
			if got.Status != models.VCSComparisonDecided || got.Result != tc.result || got.Reason != tc.reason {
				t.Fatalf("decision = %s/%s/%s, want decided/%s/%s", got.Status, got.Result, got.Reason, tc.result, tc.reason)
			}
			if got.Result == "complete" && (len(got.Paths) != 2 || got.Paths[0] != "a\nb" || got.Paths[1] != " x " || got.Author != "Ada") {
				t.Fatalf("decision lost path bytes or kept author controls: %v, %q", got.Paths, got.Author)
			}
		})
	}
}

func TestGenericGitComparisonReportCap(t *testing.T) {
	f := setupWorkItemRunner(t)
	runner := f.hostedRunner(t)
	conn := f.genericGitConnection(t, f.orgA, models.GitAuthNone, "")
	x := f.newComparison(t, conn)
	key := uuid.NewString()
	f.claimHosted(t, runner, x.item, key)
	const limit = 2 << 20
	for _, streamed := range []bool{false, true} {
		body := strings.NewReader(strings.Repeat(" ", limit+128))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+x.item.ID+"/complete", body)
		if streamed {
			req.ContentLength = -1
		}
		req.Header.Set("X-Test-Key", key)
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		want := body.Size()
		if streamed {
			want -= limit + 1
		}
		if rec.Code != http.StatusRequestEntityTooLarge || int64(body.Len()) != want {
			t.Fatalf("streamed=%t: completion = %d, bytes left = %d, want 413 and %d", streamed, rec.Code, body.Len(), want)
		}
	}
}
