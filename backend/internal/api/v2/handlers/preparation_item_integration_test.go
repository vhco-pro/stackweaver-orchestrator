// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// preparedRun is a fetching run with a tool whose snapshot was accepted, and its prepare item.
type preparedRun struct {
	run    *models.Run
	cv     *models.ConfigurationVersion
	p      models.Preparation
	item   models.WorkItem
	source string // the source archive as it was uploaded
}

// preparedRun captures a run whose version records settings; the prepare item waits on pool A.
func (f *workItemRunnerFixture) preparedRun(t *testing.T, settings *models.PreparationSettings, manifest string) preparedRun {
	t.Helper()
	run, cv := f.toolRun(t, settings)
	// The engine version is that of the workspace, and needs no published version list.
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("tofu_version", "1.13.14").Error; err != nil {
		t.Fatal(err)
	}
	snapshot := f.captureClaimed(t, run)
	if rec := f.uploadWith(t, "wi", snapshot.ID, captureCommit, manifest); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	f.complete(t, snapshot.ID, "completed", captureCommit)
	found, items := f.preparations(t, cv.ID), f.prepareItems(t, run)
	if len(found) != 1 || len(items) != 1 {
		t.Fatalf("%d preparations and %d items, want one of each", len(found), len(items))
	}
	return preparedRun{run: run, cv: cv, p: found[0], item: items[0], source: "snapshot of " + captureCommit}
}

func customSettings() *models.PreparationSettings {
	return &models.PreparationSettings{Tool: "custom", Command: "make synth", WorkingDirectory: "out"}
}

// terrainSettings record a tool that has a default image, so its item can be given a job token.
func terrainSettings() *models.PreparationSettings {
	return &models.PreparationSettings{Tool: "cdk-terrain"}
}

// A prepare item gets the source, the command and what installs OpenTofu, and no variable, state,
// credential, identity or Galaxy server (D4).
func TestPreparationArtifacts(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.SetMirror(&runnercontract.Mirror{
		HTTPSProxy: "http://user:proxy-password-marker@proxy.example.test:3128", ProviderNetworkMirror: "https://mirror.example.test/",
		GalaxyServers: []runnercontract.GalaxyServer{{Name: "hub", URL: "https://hub.example.test/", Token: "galaxy-token-marker"}},
	})
	r := f.preparedRun(t, &models.PreparationSettings{
		Tool: "cdk-terrain", Directory: "./infra/", WorkingDirectory: "infra/cdktf.out/stacks/net",
	}, typescriptManifest(t))
	for _, v := range []models.Variable{
		{WorkspaceID: r.run.WorkspaceID, Key: "password", Value: "terraform-variable-marker", Category: "terraform"},
		{WorkspaceID: r.run.WorkspaceID, Key: "SECRET", Value: "environment-variable-marker", Category: "env"},
	} {
		if err := f.db.Create(&v).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.Variable{}, "id = ?", v.ID) })
	}

	token := f.claim(t, "a2", r.item.ID, "wp")
	if !token.Preparation || token.Identity != nil || token.RequiresIsolation {
		t.Errorf("job token preparation %t, identity %+v, isolation %t; want a preparation with no identity",
			token.Preparation, token.Identity, token.RequiresIsolation)
	}

	rec, art := f.artifacts(t, "wp", r.item.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts: %d %s", rec.Code, rec.Body.String())
	}
	var records int64
	if err := f.db.Model(&models.JobSecretRecord{}).Where("run_id = ?", r.run.ID).Count(&records).Error; err != nil {
		t.Fatalf("counting records for a preparing run: %v", err)
	}
	if records != 0 {
		t.Errorf("prepare handout created %d run secret records, want zero", records)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"contract_version", "job_id", "kind", "mirror", "preparation", "timeout_seconds"}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
		t.Errorf("artifacts hold %v, want only %v", got, want)
	}
	for _, secret := range []string{"marker", "glpat-"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("artifacts hold %q: %s", secret, rec.Body.String())
		}
	}
	if art.Mirror == nil || len(art.Mirror.GalaxyServers) != 0 || art.Mirror.HTTPSProxy == "" || art.Mirror.ProviderNetworkMirror == "" {
		t.Errorf("mirror %+v, want the deployment's without its Galaxy servers", art.Mirror)
	}
	if art.TimeoutSeconds <= 0 {
		t.Error("no time limit")
	}
	job := art.Preparation
	definition := mustDefinition(t, "cdk-terrain")
	language, _ := definition.Language("typescript", "npm")
	if job == nil || job.Tool != "cdk-terrain" || job.Command != language.Command || job.Directory != "infra" ||
		job.WorkingDirectory != "infra/cdktf.out/stacks/net" || job.TofuVersion != "1.13.14" || !maps.Equal(job.Environment, language.Environment) {
		t.Fatalf("preparation job %+v", job)
	}
	source, err := base64.StdEncoding.DecodeString(job.Source)
	if err != nil || string(source) != r.source || job.SourceBlob != nil {
		t.Errorf("source %q, %v, blob %+v, want the uploaded snapshot inline", source, err, job.SourceBlob)
	}

	// The next one is not marked: only a prepare item is a preparation.
	other, _ := f.toolRun(t, customSettings())
	snapshot := f.captureClaimed(t, other)
	if code, tok := f.mintJobToken(t, f.r, f.svc, "a2", snapshot.ID, "wi"); code != http.StatusOK || tok.Preparation {
		t.Errorf("a snapshot's token: %d, marked as a preparation %t", code, tok.Preparation)
	}
}

// A large source archive is read through the blob route, which serves it to this item's attempt and
// nothing else (D4).
func TestPreparationSourceBlob(t *testing.T) {
	f := setupWorkItemRunner(t)
	f.h.inlineArtifactLimit = 4
	r := f.preparedRun(t, terrainSettings(), typescriptManifest(t))
	f.claim(t, "a2", r.item.ID, "wp")
	base := "/api/v2/runner/jobs/" + r.item.ID

	rec := runnerDoAnnouncing(t, f.r, "wp", base+"/artifacts", runnercontract.CapabilityBlob)
	var art runnercontract.WorkItemArtifacts
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &art) != nil || art.Preparation == nil || art.Preparation.SourceBlob == nil {
		t.Fatalf("artifacts: %d %s, want a blob", rec.Code, rec.Body.String())
	}
	ref := art.Preparation.SourceBlob
	if art.Preparation.Source != "" || ref.SizeBytes != int64(len(r.source)) || ref.Path != base+"/blob/source.tar.gz" {
		t.Fatalf("blob %+v with inline source %q", ref, art.Preparation.Source)
	}
	for range 2 { // a retry reads it again
		got := runnerDo(t, f.r, "wp", http.MethodGet, ref.Path, nil)
		if got.Code != http.StatusOK || got.Body.String() != r.source {
			t.Fatalf("blob: %d %q", got.Code, got.Body.String())
		}
	}
	for _, name := range []string{"config.tar.gz", "state", "cache/provider/" + strings.Repeat("a", 64), "other"} {
		if got := runnerDo(t, f.r, "wp", http.MethodGet, base+"/blob/"+name, nil); got.Code != http.StatusNotFound {
			t.Errorf("blob %s: %d %s, want 404", name, got.Code, got.Body.String())
		}
	}
	if got := runnerDo(t, f.r, "a2", http.MethodGet, ref.Path, nil); got.Code != http.StatusForbidden {
		t.Errorf("with the launcher's key: %d, want 403", got.Code)
	}
	// A later attempt of the item: this token reads nothing any more.
	if err := f.db.Model(&models.WorkItem{}).Where("id = ?", r.item.ID).Update("attempt", 2).Error; err != nil {
		t.Fatal(err)
	}
	if got := runnerDo(t, f.r, "wp", http.MethodGet, ref.Path, nil); got.Code != http.StatusForbidden {
		t.Errorf("for an earlier attempt: %d, want 403", got.Code)
	}
}

// The API hands out no prepare item of a run that no longer waits, and leaves the run as it is (D6).
func TestPreparationOfAnEndedRunIsNotHandedOut(t *testing.T) {
	t.Run("before the claim", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		r := f.preparedRun(t, terrainSettings(), typescriptManifest(t))
		f.endRun(t, r.run, models.RunStatusCancelled)
		if got := f.offeredTo(t, "a2"); slices.Contains(got, r.item.ID) {
			t.Errorf("offered %v, want not the prepare item of a canceled run", got)
		}
		// An offer made just before the run ended.
		if rec := runnerDo(t, f.r, "a2", http.MethodPost, "/api/v2/runner/jobs/"+r.item.ID+"/start",
			runnercontract.JobStartRequest{RunnerID: f.runnerA2.ID.String()}); rec.Code != http.StatusOK {
			t.Fatalf("claim: %d %s", rec.Code, rec.Body.String())
		}
		if code, _ := f.mintJobToken(t, f.r, f.svc, "a2", r.item.ID, "wp"); code != http.StatusForbidden {
			t.Errorf("job token: %d, want 403", code)
		}
		f.wantRunStatus(t, r.run, models.RunStatusCancelled)
	})
	t.Run("after the claim", func(t *testing.T) {
		f := setupWorkItemRunner(t)
		f.h.inlineArtifactLimit = 4
		r := f.preparedRun(t, terrainSettings(), typescriptManifest(t))
		f.claim(t, "a2", r.item.ID, "wp")
		f.endRun(t, r.run, models.RunStatusDiscarded)
		rec, _ := f.artifacts(t, "wp", r.item.ID)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), runnercontract.ErrorCodeJobTerminal) {
			t.Errorf("artifacts: %d %s, want the job as finished", rec.Code, rec.Body.String())
		}
		blob := runnerDo(t, f.r, "wp", http.MethodGet, "/api/v2/runner/jobs/"+r.item.ID+"/blob/source.tar.gz", nil)
		if blob.Code != http.StatusForbidden {
			t.Errorf("blob: %d %s, want 403", blob.Code, blob.Body.String())
		}
		f.wantRunStatus(t, r.run, models.RunStatusDiscarded)
		if version := f.version(t, r.cv.ID); version.Status != models.ConfigurationVersionStatusFetching || version.ErrorMessage != "" {
			t.Errorf("version %s %q, want it left as it was", version.Status, version.ErrorMessage)
		}
	})
}

func (f *workItemRunnerFixture) endRun(t *testing.T, run *models.Run, status models.RunStatus) {
	t.Helper()
	if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("status", status).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *workItemRunnerFixture) wantRunStatus(t *testing.T, run *models.Run, want models.RunStatus) {
	t.Helper()
	var stored models.Run
	if err := f.db.Select("id", "status").Take(&stored, "id = ?", run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != want {
		t.Errorf("run %s, want %s", stored.Status, want)
	}
}

func (f *workItemRunnerFixture) version(t *testing.T, id string) models.ConfigurationVersion {
	t.Helper()
	var cv models.ConfigurationVersion
	if err := f.db.Take(&cv, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return cv
}
