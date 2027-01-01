// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/syncexec"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// customWith are the settings of a Custom tool, which has no default image, so it names an own one.
func (f *workItemRunnerFixture) customWith(t *testing.T, command, directory string, submodules bool) *models.PreparationSettings {
	t.Helper()
	image := f.runImage(t, f.orgA, "registry.example.test/own/tools:1")
	return &models.PreparationSettings{Tool: "custom", Command: command, RunImageID: &image.ID, WorkingDirectory: directory, Submodules: submodules}
}

// stubTofu stands in for the OpenTofu a preparation installs.
func stubTofu(t *testing.T) func(string, string) (string, error) {
	return func(version, _ string) (string, error) {
		binary := filepath.Join(t.TempDir(), "tofu-"+version)
		return binary, os.WriteFile(binary, []byte("#!/bin/sh\necho '{}'\n"), 0o700) //nolint:gosec // the stub must be executable
	}
}

// acceptSource uploads files as the capture's snapshot and completes it.
func (f *workItemRunnerFixture) acceptSource(t *testing.T, snapshot string, files map[string]string) string {
	t.Helper()
	source, manifest := string(gzTar(t, files)), encoded(t, &runnercontract.CaptureManifest{})
	if rec := f.uploadSized(t, "wi", snapshot, captureCommit, source+manifest, strconv.Itoa(len(manifest))); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	f.complete(t, snapshot, "completed", captureCommit)
	return source
}

// Two workspaces on one commit that differ in submodules, working directory and pool are each
// prepared with their own, and a stack that is missing fails its own run only (AC-11).
func TestTwoWorkspacesOfOneCommitArePreparedSeparately(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	f.vcsConn = conn.ID
	f.declareCapabilities(t, f.runnerA3, runnercontract.CapabilityJobToken, runnercontract.CapabilityWorkItems)
	if err := f.db.Model(f.runnerA3).Update("driver", "kubernetes").Error; err != nil {
		t.Fatal(err)
	}
	stacks := []struct {
		directory, launcher, key string
		submodules               bool
		pool                     *models.Runner
	}{
		{directory: "stacks/network", launcher: "a2", key: "wp", submodules: true, pool: f.runnerA2},
		{directory: "stacks/app", launcher: "a3", key: "wp3", submodules: false, pool: f.runnerA3},
	}
	var runs []*models.Run
	var items []models.WorkItem
	var sources []string
	for _, stack := range stacks {
		run, cv := f.toolRun(t, f.customWith(t, "make "+stack.directory, stack.directory, stack.submodules))
		if err := f.db.Model(&models.Run{}).Where("id = ?", run.ID).Update("agent_pool_id", stack.pool.AgentPoolID).Error; err != nil {
			t.Fatal(err)
		}
		snapshot := f.captureClaimed(t, run)
		if rec, art := f.artifacts(t, "wi", snapshot.ID); rec.Code != http.StatusOK || art.Clone == nil || art.Clone.Submodules != stack.submodules {
			t.Fatalf("capture: %d %s, want submodules %t", rec.Code, rec.Body.String(), stack.submodules)
		}
		if token := f.submoduleToken(t, "wi", snapshot.ID, "acme/shared"); (token.Code == http.StatusOK) != stack.submodules {
			t.Errorf("a submodule token with submodules %t: %d %s", stack.submodules, token.Code, token.Body.String())
		}
		sources = append(sources, f.acceptSource(t, snapshot.ID, map[string]string{stack.directory + "/marker": stack.directory}))
		if found := f.preparations(t, cv.ID); len(found) != 1 {
			t.Fatalf("%d preparations of %s, want one", len(found), stack.directory)
		}
		prepared := f.prepareItems(t, run)
		if len(prepared) != 1 {
			t.Fatalf("%d prepare items of %s, want one", len(prepared), stack.directory)
		}
		runs, items = append(runs, run), append(items, prepared[0])
	}

	for i, stack := range stacks {
		if items[i].AgentPoolID == nil || *items[i].AgentPoolID != *stack.pool.AgentPoolID {
			t.Errorf("%s is prepared on pool %v, want its own %s", stack.directory, items[i].AgentPoolID, stack.pool.AgentPoolID)
		}
		other := stacks[1-i].launcher
		if offered := f.offeredTo(t, "a2"); stack.launcher != "a2" && slices.Contains(offered, items[i].ID) {
			t.Errorf("%s is offered to %s's pool", stack.directory, other)
		}
		f.claim(t, stack.launcher, items[i].ID, stack.key)
		rec, art := f.artifacts(t, stack.key, items[i].ID)
		if rec.Code != http.StatusOK || art.Preparation == nil {
			t.Fatalf("artifacts of %s: %d %s", stack.directory, rec.Code, rec.Body.String())
		}
		source, err := base64.StdEncoding.DecodeString(art.Preparation.Source)
		if err != nil || string(source) != sources[i] || art.Preparation.WorkingDirectory != stack.directory || art.Preparation.Command != "make "+stack.directory {
			t.Errorf("%s was given directory %q, command %q and another source: %v", stack.directory, art.Preparation.WorkingDirectory, art.Preparation.Command, err)
		}
	}

	f.finishPreparation(t, items[0].ID, JobCompleteRequest{Status: "failed", ErrorMessage: "the stack stacks/network is not there"})
	f.wantRunStatus(t, runs[0], models.RunStatusErrored)
	f.wantRunStatus(t, runs[1], models.RunStatusPending)
}

// A command that prints everything it can read finds no variable, Galaxy token or Git credential of
// the workspace or the platform, run by the real executor against the runner API (AC-03).
func TestPreparationCommandFindsNoSecret(t *testing.T) {
	f := setupWorkItemRunner(t)
	_, conn := f.githubApp(t)
	f.vcsConn = conn.ID
	f.h.SetMirror(&runnercontract.Mirror{
		GalaxyServers: []runnercontract.GalaxyServer{{Name: "hub", URL: "https://hub.example.test/", Token: "galaxy-token-marker"}},
	})
	const command = `echo started-marker
env
cat /proc/self/mountinfo
find . .. "$HOME" -type f -size -64k -exec cat {} +
mkdir -p out && echo '{}' > out/main.tf.json`
	run, cv := f.toolRun(t, f.customWith(t, command, "out", false))
	for _, v := range []models.Variable{
		{WorkspaceID: run.WorkspaceID, Key: "password", Value: "terraform-variable-marker", Category: "terraform"},
		{WorkspaceID: run.WorkspaceID, Key: "SECRET", Value: "environment-variable-marker", Category: "env"},
	} {
		if err := f.db.Create(&v).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.Variable{}, "id = ?", v.ID) })
	}
	snapshot := f.captureClaimed(t, run)
	_, clone := f.artifacts(t, "wi", snapshot.ID)
	if clone.Clone == nil || clone.Clone.Token == "" {
		t.Fatalf("the capture has no Git credential to look for")
	}
	f.acceptSource(t, snapshot.ID, map[string]string{"main.sh": "source-marker\n"})
	item := f.prepareItems(t, run)[0]
	token := f.claim(t, "a2", item.ID, "wp")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-Key", "wp")
		f.r.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client := executor.NewClient(server.URL, token.Token, f.runnerA2.ID.String())
	res := syncexec.Execute(t.Context(), client, item.ID, syncexec.Options{
		WorkRoot: t.TempDir(),
		Tofu:     stubTofu(t),
	})
	output, err := repository.NewPreparationRepository(f.db).Output(t.Context(), f.preparations(t, cv.ID)[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "completed" {
		t.Fatalf("ended %q: %s\n%s", res.Status, res.ErrorMessage, output)
	}
	for _, want := range []string{"started-marker", "source-marker", "CI=true"} {
		if !strings.Contains(output, want) {
			t.Fatalf("the output lacks %q, so it shows nothing: %s", want, output)
		}
	}
	for _, secret := range []string{
		"terraform-variable-marker", "environment-variable-marker", "galaxy-token-marker",
		clone.Clone.Token, token.Token,
	} {
		if strings.Contains(output, secret) {
			t.Errorf("the command found %q", secret)
		}
	}
}

// Normal and guarded applies of a prepared run use the files its plan used, whatever the branch,
// the tool settings and the working directory have become, and prepare nothing again (AC-02).
func TestPreparedApplyKeepsItsPlansFiles(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	router, keys, ring := f.planRouter(t, store)
	run := f.seedRunWithConfig(t, store, gzTar(t, map[string]string{"out/.terraform.lock.hcl": testProviderLock, "out/cdk.tf.json": "{}"}))
	cv := *run.ConfigurationVersionID
	source := "preparation-source/" + run.ID
	if err := store.Put(t.Context(), source, gzTar(t, map[string]string{"main.ts": ""})); err != nil {
		t.Fatal(err)
	}
	settings := &models.PreparationSettings{Tool: "cdk-terrain", WorkingDirectory: "out"}
	if err := f.db.Model(&models.ConfigurationVersion{ID: cv}).Select("PreparationSettings").
		Updates(&models.ConfigurationVersion{PreparationSettings: settings}).Error; err != nil {
		t.Fatal(err)
	}
	p := &models.Preparation{ConfigurationVersionID: &cv, Tool: "cdk-terrain", SourceArchiveKey: source, Status: models.PreparationStatusCompleted}
	if err := f.db.Create(p).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.mintJobToken(t, router, keys, "a1", run.ID, "plan-job"); code != http.StatusOK {
		t.Fatal(code)
	}
	planned, _ := artifactsAs(t, router, "plan-job", run.ID, "")
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+run.ID+"/plan", bytes.NewReader(providerLockPlan(t, testProviderLock)))
	req.Header.Set("X-Test-Key", "plan-job")
	req.Header.Set(runnercontract.PlanInvocationHeader, strings.Repeat("a", 64))
	req.Header.Set(runnercontract.PlanEngineHeader, strings.Repeat("b", 64))
	upload := httptest.NewRecorder()
	router.ServeHTTP(upload, req)
	if upload.Code != http.StatusOK {
		t.Fatalf("saving the plan: %d %s", upload.Code, upload.Body.String())
	}

	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Updates(map[string]any{
		"vcs_branch": "other", "working_directory": "elsewhere", "preparation_tool": "custom", "preparation_command": "make other",
	}).Error; err != nil {
		t.Fatal(err)
	}
	f.startSavedPlanApply(t, router, keys, run.ID)
	same := func(name string, got runnercontract.TofuArtifacts) {
		t.Helper()
		if got.WorkingDirectory != "out" || got.ConfigTarball != planned.ConfigTarball || !reflect.DeepEqual(got.ConfigTarballBlob, planned.ConfigTarballBlob) {
			t.Errorf("the %s apply works in %q with other files than its plan", name, got.WorkingDirectory)
		}
	}
	applied, _ := artifactsAs(t, router, "apply-job", run.ID, "")
	same("normal", applied)

	if err := f.db.Model(run).Updates(map[string]any{"placement_driver": "docker", "placement_placement_id": "job-attempt-2"}).Error; err != nil {
		t.Fatal(err)
	}
	guarded, _ := f.blobRouterWithMutationAuthority(t, store, &admissionTestAuthority{})
	held, _ := artifactsAs(t, guarded, "apply-job", run.ID, "", map[string]string{runnercontract.MutationPreparationHeader: "1"})
	if held.MutationClaim == nil {
		t.Fatal("the apply was not a guarded one")
	}
	if held.WorkingDirectory != "out" || (held.ConfigTarball == "" && held.ConfigTarballBlob == nil) {
		t.Errorf("the guarded apply works in %q, want the recorded directory and the prepared files", held.WorkingDirectory)
	}
	planSecrets, known, err := repository.ReadRunSecretRecord(t.Context(), f.db, ring, f.orgA, run.ID, "plan")
	if err != nil || !known || len(planSecrets) != 0 {
		t.Fatal("the prepared configuration's plan did not leave a known empty record")
	}
	applySecrets, known, err := repository.ReadRunSecretRecord(t.Context(), f.db, ring, f.orgA, run.ID, "apply")
	if err != nil || !known || held.Registry == nil || len(held.Registry.Hosts) != 1 ||
		!slices.Contains(applySecrets, repository.JobSecretEntry{
			Name: runnercontract.TofuTokenEnvName(held.Registry.Hosts[0].Host), Value: held.Registry.Hosts[0].Token, Class: repository.JobSecret,
		}) {
		t.Fatal("the prepared configuration's apply record does not hold its registry credential")
	}

	var preparations, items int64
	f.db.Model(&models.Preparation{}).Where("configuration_version_id = ?", cv).Count(&preparations)
	f.db.Model(&models.WorkItem{}).Where("run_id = ?", run.ID).Count(&items)
	if preparations != 1 || items != 0 {
		t.Errorf("%d preparations and %d new work items, want the one of the plan and none", preparations, items)
	}
}
