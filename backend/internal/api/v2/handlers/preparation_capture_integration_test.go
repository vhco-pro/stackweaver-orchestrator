// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// toolRun seeds a fetching run whose version records settings, on pool A.
func (f *workItemRunnerFixture) toolRun(t *testing.T, settings *models.PreparationSettings) (*models.Run, *models.ConfigurationVersion) {
	t.Helper()
	run, cv := f.fetchingRun(t, captureCommit, "refs/pull/7/head")
	if err := f.db.Model(cv).Select("PreparationSettings").Updates(&models.ConfigurationVersion{PreparationSettings: settings}).Error; err != nil {
		t.Fatal(err)
	}
	return run, cv
}

func (f *workItemRunnerFixture) preparations(t *testing.T, cvID string) []models.Preparation {
	t.Helper()
	var found []models.Preparation
	if err := f.db.Where("configuration_version_id = ?", cvID).Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	return found
}

func (f *workItemRunnerFixture) prepareItems(t *testing.T, run *models.Run) []models.WorkItem {
	t.Helper()
	var found []models.WorkItem
	if err := f.db.Where("run_id = ? AND kind = ?", run.ID, models.WorkItemConfigurationPrepare).Find(&found).Error; err != nil {
		t.Fatal(err)
	}
	return found
}

func typescriptManifest(t *testing.T) string {
	t.Helper()
	return encoded(t, &runnercontract.CaptureManifest{
		Preparation: &runnercontract.RecognizedPreparation{Tool: "cdk-terrain", Language: "typescript", PackageManager: "npm"},
	})
}

// An accepted snapshot of a run with a tool keeps the version fetching and asks for its preparation
// in the same transaction. A repeated upload, its completion and a late failure report leave that
// as it is (#D2).
func TestPreparationFromAnAcceptedSnapshot(t *testing.T) {
	f := setupWorkItemRunner(t)
	run, cv := f.toolRun(t, &models.PreparationSettings{Tool: "cdk-terrain", Directory: "./infra/", WorkingDirectory: "infra/cdktf.out/stacks/net"})
	item := f.captureClaimed(t, run)

	if rec, art := f.artifacts(t, "wi", item.ID); rec.Code != http.StatusOK || art.PreparationDirectory == nil || *art.PreparationDirectory != "infra" {
		t.Fatalf("artifacts = %d %s, want the prepare directory infra", rec.Code, rec.Body.String())
	}
	if rec := f.uploadWith(t, "wi", item.ID, captureCommit, typescriptManifest(t)); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}

	stored, version := f.state(t, run, cv.ID)
	if stored.Status != models.RunStatusPending || version.Status != models.ConfigurationVersionStatusFetching || version.ArchiveKey != "" {
		t.Fatalf("run %s, version %s with archive %q, want both waiting for the preparation", stored.Status, version.Status, version.ArchiveKey)
	}
	found := f.preparations(t, cv.ID)
	if len(found) != 1 {
		t.Fatalf("%d preparations, want 1", len(found))
	}
	p := found[0]
	language, ok := mustDefinition(t, "cdk-terrain").Language("typescript", "npm")
	if !ok || p.Status != models.PreparationStatusPending || p.Tool != "cdk-terrain" || p.Language != "typescript" ||
		p.Command != language.Command || p.Directory != "infra" {
		t.Errorf("preparation %+v, want a pending one with the default command for TypeScript with npm", p)
	}
	keys := f.objects(t)
	if !slices.Contains(keys, p.SourceArchiveKey) || !strings.HasPrefix(p.SourceArchiveKey, models.ConfigurationVersionStoragePrefix(cv.ID)) {
		t.Errorf("source archive %q, want the stored upload under the version's prefix among %v", p.SourceArchiveKey, keys)
	}
	items := f.prepareItems(t, run)
	if len(items) != 1 {
		t.Fatalf("%d prepare items, want 1", len(items))
	}
	if w := items[0]; w.Status != models.WorkItemStatusPending || w.PreparationID == nil || *w.PreparationID != p.ID ||
		w.AgentPoolID == nil || *w.AgentPoolID != *run.AgentPoolID || w.OrganizationID != f.orgA || w.QueuedAt == nil || w.TimeoutSeconds <= 0 {
		t.Errorf("prepare item %+v, want a queued one on the run's pool for %s", w, p.ID)
	}

	rec := f.uploadWith(t, "wi", item.ID, captureCommit, typescriptManifest(t))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already captured") {
		t.Errorf("repeated upload: %d %s, want the conflict of a captured version", rec.Code, rec.Body.String())
	}
	if now := f.objects(t); len(now) != len(keys) {
		t.Errorf("the repeated upload stored an object: %v, had %v", now, keys)
	}

	f.complete(t, item.ID, "completed", captureCommit)
	var snapshot models.WorkItem
	f.db.First(&snapshot, "id = ?", item.ID)
	stored, version = f.state(t, run, cv.ID)
	if snapshot.Status != models.WorkItemStatusCompleted || stored.Status != models.RunStatusPending || version.Status != models.ConfigurationVersionStatusFetching {
		t.Errorf("snapshot %s %q, run %s, version %s, want a completed snapshot of a waiting run",
			snapshot.Status, snapshot.ErrorMessage, stored.Status, version.Status)
	}

	// The prepare item's success is proven by the uploaded version, which it has not made here.
	prepare := items[0].ID
	f.claim(t, "a2", prepare, "wp")
	done := JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Status: "completed", WorkResult: &runnercontract.WorkResult{}}
	if rec := runnerDo(t, f.r, "wp", http.MethodPost, "/api/v2/runner/jobs/"+prepare+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("completing the prepare item: %d %s", rec.Code, rec.Body.String())
	}
	var ended models.WorkItem
	f.db.First(&ended, "id = ?", prepare)
	if ended.Status != models.WorkItemStatusFailed || !strings.Contains(ended.ErrorMessage, "without uploading the prepared files") {
		t.Errorf("prepare item %s %q, want it failed for having uploaded nothing", ended.Status, ended.ErrorMessage)
	}
}

func TestPreparationSurvivesALateFailedSnapshot(t *testing.T) {
	f := setupWorkItemRunner(t)
	run, cv := f.toolRun(t, &models.PreparationSettings{Tool: "custom", Command: "make synth", WorkingDirectory: "out"})
	item := f.captureClaimed(t, run)
	if rec := f.upload(t, item.ID, captureCommit, "source"); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	f.complete(t, item.ID, "failed", captureCommit)

	stored, version := f.state(t, run, cv.ID)
	found := f.preparations(t, cv.ID)
	if stored.Status != models.RunStatusPending || version.Status != models.ConfigurationVersionStatusFetching ||
		len(found) != 1 || found[0].Status != models.PreparationStatusPending || found[0].Command != "make synth" {
		t.Errorf("run %s %q, version %s, preparations %+v, want the preparation still waiting", stored.Status, stored.ErrorMessage, version.Status, found)
	}
}

// A preparation for which no command is known ends the run with the upload, and the upload still
// counts as the snapshot's result.
func TestPreparationWithoutACommandEndsTheRun(t *testing.T) {
	f := setupWorkItemRunner(t)
	run, cv := f.toolRun(t, &models.PreparationSettings{Tool: "cdk-terrain", WorkingDirectory: "out"})
	item := f.captureClaimed(t, run)
	if rec := f.upload(t, item.ID, captureCommit, "source"); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	f.complete(t, item.ID, "completed", captureCommit)

	stored, version := f.state(t, run, cv.ID)
	found := f.preparations(t, cv.ID)
	if stored.Status != models.RunStatusErrored || version.Status != models.ConfigurationVersionStatusErrored ||
		!strings.Contains(stored.ErrorMessage, "set a command") || version.ErrorMessage != stored.ErrorMessage {
		t.Errorf("run %s %q, version %s %q, want both errored and told to set a command", stored.Status, stored.ErrorMessage, version.Status, version.ErrorMessage)
	}
	if len(found) != 1 || found[0].Status != models.PreparationStatusFailed || found[0].ErrorMessage == "" || len(f.prepareItems(t, run)) != 0 {
		t.Errorf("preparations %+v and %d items, want one failed preparation and no item", found, len(f.prepareItems(t, run)))
	}
}

// The submodule setting a version with a tool recorded counts, for the artifacts and the tokens,
// whatever the workspace says at the capture.
func TestPreparationCaptureUsesTheRecordedSubmoduleSetting(t *testing.T) {
	for name, recorded := range map[string]bool{"on when pushed": true, "off when pushed": false} {
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			_, conn := f.githubApp(t)
			f.vcsConn = conn.ID
			run, _ := f.toolRun(t, &models.PreparationSettings{Tool: "custom", Command: "make", WorkingDirectory: "out", Submodules: recorded})
			item := f.captureClaimed(t, run)
			f.ingressSubmodules(t, item, !recorded)

			rec, art := f.artifacts(t, "wi", item.ID)
			if rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Submodules != recorded {
				t.Fatalf("artifacts = %d %s, want submodules %t", rec.Code, rec.Body.String(), recorded)
			}
			token := f.submoduleToken(t, "wi", item.ID, "acme/shared")
			if recorded && token.Code != http.StatusOK {
				t.Errorf("token request = %d %s, want a token", token.Code, token.Body.String())
			}
			if !recorded {
				refusedSubmodule(t, "a version recorded without submodules", token)
			}
		})
	}
}

func (f *workItemRunnerFixture) objects(t *testing.T) []string {
	t.Helper()
	found, err := f.store.List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range found {
		keys = append(keys, o.Key)
	}
	return keys
}

func mustDefinition(t *testing.T, id string) preparation.Definition {
	t.Helper()
	d, ok := preparation.DefaultTable().Lookup(id)
	if !ok {
		t.Fatalf("no definition %s", id)
	}
	return d
}
