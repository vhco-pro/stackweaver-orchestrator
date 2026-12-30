// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

func pythonManifest(t *testing.T) string {
	t.Helper()
	return encoded(t, &runnercontract.CaptureManifest{
		Preparation: &runnercontract.RecognizedPreparation{Tool: "cdk-terrain", Language: "python", PackageManager: "pip"},
	})
}

// runImage is a run image of an organization, removed when the test ends.
func (f *workItemRunnerFixture) runImage(t *testing.T, org uuid.UUID, image string) models.RunImage {
	t.Helper()
	img := models.RunImage{
		OrganizationID: org, Name: "prepare-" + uuid.NewString()[:8], Kind: models.RunImageKindTofu,
		Image: image, Digest: "sha256:" + strings.Repeat("b", 64),
	}
	if err := f.db.Create(&img).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.RunImage{}, "id = ?", img.ID) })
	return img
}

func ownImageSettings(id uuid.UUID) *models.PreparationSettings {
	return &models.PreparationSettings{Tool: "cdk-terrain", RunImageID: &id}
}

// The image of a prepare item is the workspace's own preparation image, else the operator's, else the
// definition's, with the toolchain that image needs. The preparation records what was used, and the
// launcher learns which toolchain copies to keep (D3, AC-10, AC-20).
func TestPreparationImages(t *testing.T) {
	definition := mustDefinition(t, "cdk-terrain")
	python, err := definition.DefaultImages("python", "pip")
	if err != nil {
		t.Fatal(err)
	}
	typescript, err := definition.DefaultImages("typescript", "npm")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(reference string) string { _, d, _ := strings.Cut(reference, "@"); return d }
	const mirrored = "registry.example.test/mirror/python:3.14-alpine"
	toolchainMirror := "registry.example.test/mirror/node:26-alpine@sha256:" + strings.Repeat("c", 64)
	operator := func(t *testing.T) preparation.Table {
		variables := map[string]string{"PREPARE_PYTHON_IMAGE": mirrored, "PREPARE_TOOLCHAIN_MUSL_IMAGE": toolchainMirror}
		table, err := settings.PreparationTable(func(key string) string { return variables[key] }, preparation.DefaultTable())
		if err != nil {
			t.Fatal(err)
		}
		return table
	}

	type chosen struct{ image, toolchain, level string }
	for _, tc := range []struct {
		name     string
		manifest func(*testing.T) string
		// settings are what the version records; own makes them name a run image.
		settings func(t *testing.T, f *workItemRunnerFixture) *models.PreparationSettings
		replaced bool
		want     chosen
	}{
		{
			name: "the default image", manifest: typescriptManifest,
			want: chosen{image: typescript.Language.Reference, level: runnercontract.ImageLevelPreparationDefault},
		},
		{
			name: "a language image and its toolchain", manifest: pythonManifest,
			want: chosen{image: python.Language.Reference, toolchain: python.Toolchain.Reference, level: runnercontract.ImageLevelPreparationDefault},
		},
		{
			name: "the operator's images", manifest: pythonManifest, replaced: true,
			want: chosen{image: mirrored, toolchain: toolchainMirror, level: runnercontract.ImageLevelPreparationDefault},
		},
		{
			name: "the workspace's own image", manifest: pythonManifest, replaced: true,
			settings: func(t *testing.T, f *workItemRunnerFixture) *models.PreparationSettings {
				return ownImageSettings(f.runImage(t, f.orgA, "registry.example.test/acme/synth:1").ID)
			},
			want: chosen{image: "registry.example.test/acme/synth:1@sha256:" + strings.Repeat("b", 64), level: "workspace"},
		},
		{
			name: "an own image deleted since", manifest: typescriptManifest,
			settings: func(*testing.T, *workItemRunnerFixture) *models.PreparationSettings {
				return ownImageSettings(uuid.New())
			},
			want: chosen{image: typescript.Language.Reference, level: runnercontract.ImageLevelPreparationDefault},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			if tc.replaced {
				f.h.SetPreparationTools(operator(t))
			}
			recorded := &models.PreparationSettings{Tool: "cdk-terrain"}
			if tc.settings != nil {
				recorded = tc.settings(t, f)
			}
			r := f.preparedRun(t, recorded, tc.manifest(t))
			// The workspace's run image belongs to plan and apply.
			run := f.runImage(t, f.orgA, "registry.example.test/acme/plan:1")
			if err := f.db.Model(&models.Workspace{}).Where("id = ?", r.run.WorkspaceID).Update("run_image_id", run.ID).Error; err != nil {
				t.Fatal(err)
			}

			token := f.claim(t, "a2", r.item.ID, "wp")
			if token.Image == nil {
				t.Fatal("the job token names no image")
			}
			got := chosen{image: token.Image.Ref, level: token.Image.Level}
			if token.Toolchain != nil {
				got.toolchain = token.Toolchain.Ref
				if token.Toolchain.Digest != digest(token.Toolchain.Ref) || token.Toolchain.Level != runnercontract.ImageLevelPreparationDefault ||
					token.Toolchain.PullCredential || token.Toolchain.PullSecret != "" {
					t.Errorf("toolchain %+v, want a platform image known by its reference's digest", token.Toolchain)
				}
			}
			if got != tc.want {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
			p := f.preparations(t, r.cv.ID)[0]
			if p.Image != token.Image.Ref || p.ImageDigest != digest(token.Image.Ref) || p.ToolchainDigest != digest(tc.want.toolchain) ||
				p.Status != models.PreparationStatusRunning || p.StartedAt == nil {
				t.Errorf("preparation %s image %q digest %q toolchain %q started %v", p.Status, p.Image, p.ImageDigest, p.ToolchainDigest, p.StartedAt)
			}
			if item := f.prepareItems(t, r.run)[0]; item.Placement.Image != token.Image.Ref || item.Placement.ImageLevel != token.Image.Level {
				t.Errorf("work item records %q at level %q", item.Placement.Image, item.Placement.ImageLevel)
			}

			rec := runnerDo(t, f.r, "a2", http.MethodPost, "/api/v2/runner/heartbeat",
				runnercontract.HeartbeatRequest{RunnerID: f.runnerA2.ID.String(), Status: "online", AvailableCapacity: 1})
			var beat runnercontract.HeartbeatResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &beat); err != nil {
				t.Fatal(err)
			}
			musl := digest(typescript.Language.Reference)
			if tc.replaced {
				musl = digest(toolchainMirror)
			}
			if len(beat.ToolchainDigests) != 2 || !slices.Contains(beat.ToolchainDigests, musl) {
				t.Errorf("toolchain digests %v, want both libraries', %s among them", beat.ToolchainDigests, musl)
			}
		})
	}
}

// Without an own image a preparation needs a default one. A tool without it ends the run.
func TestPreparationWithoutAnImage(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.preparedRun(t, customSettings(), "")
	base := "/api/v2/runner/jobs/" + r.item.ID
	if rec := runnerDo(t, f.r, "a2", http.MethodPost, base+"/start", runnercontract.JobStartRequest{RunnerID: f.keyRunner("a2")}); rec.Code != http.StatusOK {
		t.Fatalf("claiming: %d %s", rec.Code, rec.Body.String())
	}
	if code, tok := f.mintJobToken(t, f.r, f.svc, "a2", r.item.ID, "wp"); code == http.StatusOK {
		t.Fatalf("an item with no image got a job token: %+v", tok)
	}
	const want = "preparing the configuration failed: Another tool that generates OpenTofu has no default image: set an image of your own for the preparation"
	var run models.Run
	if err := f.db.First(&run, "id = ?", r.run.ID).Error; err != nil {
		t.Fatal(err)
	}
	if p := f.preparations(t, r.cv.ID)[0]; run.Status != models.RunStatusErrored || run.ErrorMessage != want || p.Status != models.PreparationStatusFailed {
		t.Errorf("run %s %q, preparation %s", run.Status, run.ErrorMessage, p.Status)
	}
}

func TestPreparationReattachmentSettlesOnlyStoppedCurrentClaim(t *testing.T) {
	f := setupWorkItemRunner(t)
	image := f.runImage(t, f.orgA, "registry.example.test/acme/synth:1")
	recorded := customSettings()
	recorded.RunImageID = &image.ID
	r := f.preparedRun(t, recorded, "")
	token := f.claim(t, "a2", r.item.ID, "wp")

	// Preparation can run while an earlier apply holds the workspace.
	ahead := *r.run
	ahead.ID = "run-ahead" + uuid.NewString()[:8]
	f.holdState(t, &ahead)

	if err := f.db.Delete(&models.RunImage{}, "id = ?", image.ID).Error; err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/runner/jobs/" + r.item.ID + "/token"
	ask := func(key string, request runnercontract.JobTokenRequest, status int, code string) {
		t.Helper()
		rec := runnerDo(t, f.r, key, http.MethodPost, path, request)
		if got := errorCode(t, rec.Body.Bytes()); rec.Code != status || got != code {
			t.Errorf("reattachment = %d %q, want %d %q: %s", rec.Code, got, status, code, rec.Body.String())
		}
	}
	request := runnercontract.JobTokenRequest{Attempt: token.Attempt, Placed: true}
	ask("a2", request, http.StatusConflict, runnercontract.ErrorCodeJobTokenRefused)
	request.Stopped = true
	ask("a1", request, http.StatusForbidden, runnercontract.ErrorCodeJobClaimStale)
	request.Attempt++
	ask("a2", request, http.StatusConflict, runnercontract.ErrorCodeJobClaimStale)
	if got := f.preparationState(t, r); got != waitingState {
		t.Errorf("refusal or stale stop changed a live preparation: %s", got)
	}
	if item := f.reload(t, r.item.ID); item.Status != models.WorkItemStatusRunning {
		t.Errorf("work item after refusal or stale stop = %s, want running", item.Status)
	}

	request.Attempt = token.Attempt
	ask("a2", request, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal)
	ask("a2", request, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal)
	if item := f.reload(t, r.item.ID); item.Status != models.WorkItemStatusFailed || item.Attempt != token.Attempt {
		t.Errorf("work item after stop = %s, attempt %d", item.Status, item.Attempt)
	}
	const reason = "preparing the configuration failed: Another tool that generates OpenTofu has no default image: set an image of your own for the preparation"
	const want = `run errored "` + reason + `", version errored "` + reason + `", preparation failed "` + reason + `"`
	if got := f.preparationState(t, r); got != want {
		t.Errorf("after stop got %s\nwant %s", got, want)
	}
	lock, err := repository.NewStateLockRepository(f.db).GetByWorkspace(r.run.WorkspaceID)
	if err != nil || lock.LockID != repository.RunStateLockID(ahead.ID) {
		t.Fatalf("the earlier apply lost its state lock: %v, %v", lock, err)
	}
}
