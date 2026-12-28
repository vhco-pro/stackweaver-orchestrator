// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestFileSyncArtifacts_ChecksVCSProjectScope(t *testing.T) {
	for _, late := range []bool{false, true} {
		name := "before preparing"
		if late {
			name = "during the provider request"
		}
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			provider, conn := f.githubApp(t)
			_, item := f.syncOnPoolA(t, conn.ID, "fs-limited-vcs")
			narrow := func() {
				if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", conn.ID).Update("organization_scoped", false).Error; err != nil {
					t.Error(err)
				}
			}
			wantCalls := 0
			if late {
				provider.beforeAnswer = narrow
				wantCalls = 1
			} else {
				narrow()
			}
			rec, artifacts := f.artifacts(t, "fs-limited-vcs", item.ID)
			if rec.Code != http.StatusForbidden || artifacts.Clone != nil ||
				!strings.Contains(rec.Body.String(), "The VCS connection is not available to this project.") ||
				strings.Contains(rec.Body.String(), "ghs_narrowed") || strings.Contains(rec.Body.String(), conn.AccountName) {
				t.Errorf("unavailable connection got %d %s", rec.Code, rec.Body.String())
			}
			if got := len(provider.requests()); got != wantCalls {
				t.Errorf("provider got %d requests, want %d", got, wantCalls)
			}
		})
	}
}

func TestWorkItemCaptureRefusesAnUnavailableConnection(t *testing.T) {
	t.Run("configuration snapshot", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		run, _ := f.fetchingRun(t, captureCommit, "refs/heads/main")
		item := f.captureClaimed(t, run)
		narrowCaptureConnection(t, f)
		assertUnavailableCapture(t, f, "wi", item.ID)
	})
	t.Run("playbook snapshot", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		pb := f.storedPlaybookNaming(t, playbookSpec{}, &models.VCSConnection{ID: f.vcsConn})
		item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
		if err != nil {
			t.Fatal(err)
		}
		f.onPool(t, item)
		f.offered(t, "a1")
		f.claim(t, "a1", item.ID, "wi")
		narrowCaptureConnection(t, f)
		assertUnavailableCapture(t, f, "wi", item.ID)
	})
	t.Run("module tag snapshot", func(t *testing.T) {
		f := setupModuleCapture(t)
		item := f.claimedCapture(t, "v1.2.3", "wi")
		narrowCaptureConnection(t, f.workItemRunnerFixture)
		assertUnavailableCapture(t, f.workItemRunnerFixture, "wi", item.ID)
	})
}

func narrowCaptureConnection(t *testing.T, f *workItemRunnerFixture) {
	t.Helper()
	if err := f.db.Model(&models.VCSConnection{}).Where("id = ?", f.vcsConn).Update("organization_scoped", false).Error; err != nil {
		t.Fatal(err)
	}
}

func assertUnavailableCapture(t *testing.T, f *workItemRunnerFixture, key, id string) {
	t.Helper()
	rec, art := f.artifacts(t, key, id)
	if rec.Code != http.StatusForbidden || art.Clone != nil ||
		!strings.Contains(rec.Body.String(), "The VCS connection is not available to this project.") {
		t.Errorf("unavailable connection got %d %s", rec.Code, rec.Body.String())
	}
	if got := f.reload(t, id).Status; got != models.WorkItemStatusFailed {
		t.Errorf("work item status = %s, want failed", got)
	}
}

func TestModuleSnapshotPublicationRefusesALimitedConnection(t *testing.T) {
	f := setupModuleCapture(t)
	item := f.claimedCapture(t, "v1.2.3", "wi")
	narrowCaptureConnection(t, f.workItemRunnerFixture)
	if got := f.uploadAs(t, "wi", item.ID, captureCommit, moduleTarball(t, `variable "a" {}`)); got != http.StatusUnprocessableEntity {
		t.Errorf("publication got %d, want 422", got)
	}
	if f.versions.Exists(f.module.ID, "1.2.3") {
		t.Error("the snapshot published a module version")
	}
}

func TestFileSyncArtifacts_HostedScopeRefusalMintsNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	provider, conn := f.githubApp(t)
	inv := f.fileSyncInventory(t, models.InventoryTypeVCS)
	if err := f.db.Model(inv).Update("vcs_connection_id", conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	inv.VCSConnectionID = &conn.ID
	item, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
	if err != nil {
		t.Fatal(err)
	}
	runner := f.hostedKubernetesRunner(t, *item.AgentPoolID)
	f.startAs(t, runner, item.ID)
	if code, token := f.mintJobToken(t, f.r, f.svc, "hosted", item.ID, "fs-hosted-limited"); code != http.StatusOK || token.Token == "" {
		t.Fatalf("minting the hosted job token: status %d", code)
	}
	if err := f.db.Model(conn).Update("organization_scoped", false).Error; err != nil {
		t.Fatal(err)
	}
	assertUnavailableCapture(t, f, "fs-hosted-limited", item.ID)
	if got := len(provider.requests()); got != 0 {
		t.Errorf("the hosted refusal called the provider %d time(s)", got)
	}
}
