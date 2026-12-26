// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// runImage seeds an Ansible run image of the organization.
func (f *waitingRunFixture) runImage(t *testing.T, name string) uuid.UUID {
	t.Helper()
	image := models.RunImage{
		ID: uuid.New(), OrganizationID: f.orgA, Name: name + "-" + uuid.NewString()[:8], Kind: models.RunImageKindAnsible,
		Image: "registry.example.test/acme/" + name + ":1",
	}
	if err := f.db.Create(&image).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.RunImage{}, "id = ?", image.ID) })
	return image.ID
}

// setRunImage selects the run image at one level: the template's, the project's or the organization's.
func (f *waitingRunFixture) setRunImage(t *testing.T, level string, image uuid.UUID) {
	t.Helper()
	target := map[string]struct {
		model  any
		column string
		id     uuid.UUID
	}{
		"template":     {&models.AnsibleJobTemplate{}, "run_image_id", f.tmpl.ID},
		"project":      {&models.Project{}, "ansible_run_image_id", f.projectA},
		"organization": {&models.Organization{}, "ansible_run_image_id", f.orgA},
	}[level]
	if err := f.db.Model(target.model).Where("id = ?", target.id).Update(target.column, image).Error; err != nil {
		t.Fatal(err)
	}
}

// placedImage releases the held job behind active, claims it and returns the run image its first job
// token recorded, nil for the platform image.
func (f *waitingRunFixture) placedImage(t *testing.T, active, held uuid.UUID) *uuid.UUID {
	t.Helper()
	f.finish(t, active)
	f.release(t, held)
	f.claimJob(t, held)
	placement := f.job(t, held).Placement
	if placement.Identity == nil {
		t.Fatal("the first job token recorded no placement decision")
	}
	return placement.Identity.RunImageID
}

// A job that waits is placed with the run image its launch resolved, whichever level is changed
// meanwhile (#1616, AC-11).
func TestWaitingJob_KeepsItsRunImage(t *testing.T) {
	setup := func(t *testing.T) *waitingRunFixture {
		t.Helper()
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		return f
	}
	for _, level := range []string{"template", "project", "organization"} {
		t.Run(level, func(t *testing.T) {
			f := setup(t)
			launched, changed := f.runImage(t, "launched"), f.runImage(t, "changed")
			f.setRunImage(t, level, launched)
			active, held := f.launch(t), f.launch(t)
			f.wantHeld(t, held.ID)
			f.setRunImage(t, level, changed)
			if got := f.placedImage(t, active.ID, held.ID); got == nil || *got != launched {
				t.Errorf("the job is placed with run image %v, want its launch's %s", got, launched)
			}
			if placement := f.job(t, held.ID).Placement; !strings.Contains(placement.Image, "/launched:") || placement.ImageLevel != "launch" {
				t.Errorf("the placement record names %q from level %q, want the launch's", placement.Image, placement.ImageLevel)
			}
		})
	}

	t.Run("unchanged", func(t *testing.T) {
		f := setup(t)
		launched := f.runImage(t, "launched")
		f.setRunImage(t, "project", launched)
		active, held := f.launch(t), f.launch(t)
		if got := f.placedImage(t, active.ID, held.ID); got == nil || *got != launched {
			t.Errorf("the job is placed with run image %v, want %s", got, launched)
		}
		if level := f.job(t, held.ID).Placement.ImageLevel; level != "project" {
			t.Errorf("the placement record says the image comes from %q, want the project", level)
		}
	})

	t.Run("set after a launch without one", func(t *testing.T) {
		f := setup(t)
		active, held := f.launch(t), f.launch(t)
		f.setRunImage(t, "template", f.runImage(t, "changed"))
		if got := f.placedImage(t, active.ID, held.ID); got != nil {
			t.Errorf("the job is placed with run image %s, want the platform image of its launch", got)
		}
	})

	t.Run("from before the binding", func(t *testing.T) {
		f := setup(t)
		changed := f.runImage(t, "changed")
		f.setRunImage(t, "template", f.runImage(t, "launched"))
		active, held := f.launch(t), f.launch(t)
		if err := f.db.Model(held).Updates(map[string]any{"run_image_id": nil, "run_image_bound": false}).Error; err != nil {
			t.Fatal(err)
		}
		f.setRunImage(t, "template", changed)
		if got := f.placedImage(t, active.ID, held.ID); got == nil || *got != changed {
			t.Errorf("the job is placed with run image %v, want the one resolved at placement, %s", got, changed)
		}
	})

	// The job never runs in another image than its launch's, so one that was deleted, or that its project
	// may no longer use, refuses the start.
	for name, tc := range map[string]struct {
		change func(t *testing.T, f *waitingRunFixture, image uuid.UUID)
		reason string
	}{
		"deleted": {func(t *testing.T, f *waitingRunFixture, image uuid.UUID) {
			t.Helper()
			f.editRunImage(t, image, nil)
		}, "no longer exists"},
		"of the other engine": {func(t *testing.T, f *waitingRunFixture, image uuid.UUID) {
			t.Helper()
			f.editRunImage(t, image, map[string]any{"kind": models.RunImageKindTofu})
		}, "may no longer use it"},
		"of another organization": {func(t *testing.T, f *waitingRunFixture, image uuid.UUID) {
			t.Helper()
			other := models.Organization{ID: uuid.New(), Name: "other-" + uuid.NewString()[:8]}
			if err := f.db.Create(&other).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.db.Delete(&models.Organization{}, "id = ?", other.ID) })
			f.editRunImage(t, image, map[string]any{"organization_id": other.ID})
		}, "may no longer use it"},
		"of a registry that is not allowed": {func(_ *testing.T, f *waitingRunFixture, _ uuid.UUID) {
			f.h.SetAllowedRegistries([]string{"other.example.test"})
		}, "allowed_registries"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			held := f.startedInImage(t, func(launched uuid.UUID) { tc.change(t, f, launched) })
			rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+held.String()+"/token", nil)
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), tc.reason) {
				t.Errorf("the job token returned %d %s, want 409 with %q", rec.Code, rec.Body.String(), tc.reason)
			}
		})
	}

	// The image record is what the job is bound to, so an edit of it applies to a waiting job.
	t.Run("edited", func(t *testing.T) {
		f := setup(t)
		launched := f.runImage(t, "launched")
		f.setRunImage(t, "template", launched)
		active, held := f.launch(t), f.launch(t)
		f.editRunImage(t, launched, map[string]any{"image": "registry.example.test/acme/edited:2"})
		if got := f.placedImage(t, active.ID, held.ID); got == nil || *got != launched {
			t.Errorf("the job is placed with run image %v, want %s", got, launched)
		}
		if image := f.job(t, held.ID).Placement.Image; !strings.Contains(image, "/edited:2") {
			t.Errorf("the job is placed in %q, want what the record names now", image)
		}
	})
}

// editRunImage changes the columns of a run image, or deletes it when there are none.
func (f *waitingRunFixture) editRunImage(t *testing.T, image uuid.UUID, columns map[string]any) {
	t.Helper()
	row := f.db.Model(&models.RunImage{}).Where("id = ?", image)
	if columns == nil {
		row = row.Delete(&models.RunImage{})
	} else {
		row = row.Updates(columns)
	}
	if row.Error != nil || row.RowsAffected != 1 {
		t.Fatalf("changing the run image: %d rows, %v", row.RowsAffected, row.Error)
	}
}

// startedInImage launches a job with a run image, selects another image, calls change with the first one
// while the job waits, and then releases and claims the job without asking for its token.
func (f *waitingRunFixture) startedInImage(t *testing.T, change func(launched uuid.UUID)) uuid.UUID {
	t.Helper()
	launched := f.runImage(t, "launched")
	f.setRunImage(t, "template", launched)
	active, held := f.launch(t), f.launch(t)
	f.setRunImage(t, "template", f.runImage(t, "changed"))
	change(launched)
	f.finish(t, active.ID)
	f.release(t, held.ID)
	start := runnercontract.JobStartRequest{RunnerID: f.keyRunner("a1")}
	if rec := runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+held.ID.String()+"/start", start); rec.Code != http.StatusOK {
		t.Fatalf("claiming the job: %d %s", rec.Code, rec.Body.String())
	}
	return held.ID
}

// A launcher that lost the answer to its first token request asks again. When the kept image cannot be used
// by then, the attempt ends with the reason: the job has not started, and an answer without an image would
// start it in the platform's. A job whose executor has reported in keeps running (#1616, AC-11).
func TestWaitingJob_RunImageGoneBeforeATokenRetry(t *testing.T) {
	ask := func(t *testing.T, f *waitingRunFixture, id uuid.UUID, body any) *httptest.ResponseRecorder {
		t.Helper()
		return runnerDo(t, f.r, "a1", http.MethodPost, "/api/v2/runner/jobs/"+id.String()+"/token", body)
	}
	token := func(t *testing.T, f *waitingRunFixture, id uuid.UUID) *httptest.ResponseRecorder {
		t.Helper()
		return ask(t, f, id, nil)
	}
	setup := func(t *testing.T) (*waitingRunFixture, uuid.UUID, uuid.UUID) {
		t.Helper()
		f := setupWaitingRun(t)
		f.publish(t, "s1")
		var launched uuid.UUID
		id := f.startedInImage(t, func(image uuid.UUID) { launched = image })
		rec := token(t, f, id)
		var tok runnercontract.JobToken
		if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil || rec.Code != http.StatusOK || tok.Image == nil || tok.Image.ID != launched.String() {
			t.Fatalf("the first token request returned %d %s, want the launch's image", rec.Code, rec.Body.String())
		}
		return f, id, launched
	}

	unusable := map[string]func(t *testing.T, f *waitingRunFixture, image uuid.UUID){
		"deleted": func(t *testing.T, f *waitingRunFixture, image uuid.UUID) { t.Helper(); f.editRunImage(t, image, nil) },
		"of the other engine": func(t *testing.T, f *waitingRunFixture, image uuid.UUID) {
			t.Helper()
			f.editRunImage(t, image, map[string]any{"kind": models.RunImageKindTofu})
		},
		"of a registry that is not allowed": func(_ *testing.T, f *waitingRunFixture, _ uuid.UUID) {
			f.h.SetAllowedRegistries([]string{"other.example.test"})
		},
	}
	for name, change := range unusable {
		t.Run(name, func(t *testing.T) {
			f, id, launched := setup(t)
			change(t, f, launched)
			rec := token(t, f, id)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), runnercontract.ErrorCodeJobTerminal) {
				t.Errorf("the retry returned %d %s, want the refusal of an ended job", rec.Code, rec.Body.String())
			}
			if job := f.job(t, id); job.Status != models.AnsibleJobStatusFailed || !strings.Contains(job.ErrorMessage, "run image") {
				t.Errorf("the job is %s with error %q, want it failed with the reason", job.Status, job.ErrorMessage)
			}
		})
	}

	t.Run("after its executor reported in", func(t *testing.T) {
		f, id, launched := setup(t)
		if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", id).Update("placement_placement_id", "executor-1").Error; err != nil {
			t.Fatal(err)
		}
		f.editRunImage(t, launched, nil)
		if rec := token(t, f, id); rec.Code != http.StatusOK {
			t.Errorf("the token of a running job returned %d %s, want 200", rec.Code, rec.Body.String())
		}
		if job := f.job(t, id); job.Status != models.AnsibleJobStatusRunning {
			t.Errorf("the job is %s with error %q, want it running", job.Status, job.ErrorMessage)
		}
	})

	// A launcher that restarted finds the placement before its executor reported in, and asks for a token
	// to supervise it. The job runs already, so the image it no longer needs does not end it.
	for name, change := range unusable {
		t.Run(name+", found placed by a restarted launcher", func(t *testing.T) {
			f, id, launched := setup(t)
			change(t, f, launched)
			job := f.job(t, id)
			if job.Placement.PlacementID != "" {
				t.Fatalf("the job records placement %q, want none: its executor has not reported in", job.Placement.PlacementID)
			}
			rec := ask(t, f, id, runnercontract.JobTokenRequest{Attempt: job.Attempt, Placed: true})
			var tok runnercontract.JobToken
			if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil || rec.Code != http.StatusOK || tok.Token == "" || tok.Image != nil {
				t.Errorf("the supervision token returned %d %s, want a token without an image", rec.Code, rec.Body.String())
			}
			if job := f.job(t, id); job.Status != models.AnsibleJobStatusRunning {
				t.Errorf("the job is %s with error %q, want it running", job.Status, job.ErrorMessage)
			}
		})
	}
}
