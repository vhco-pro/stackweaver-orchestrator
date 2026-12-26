// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a capture records about its submodules, where it is read, and what a failed one leaves (#1628,
// AC-08, AC-09).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestCapture_'

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	ansiblehandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// manifestOf is a manifest that names one submodule at commit, and pointers Git LFS pointer files.
func manifestOf(path, commit string, pointers int) *runnercontract.CaptureManifest {
	return &runnercontract.CaptureManifest{
		Submodules:      []runnercontract.CapturedSubmodule{{Path: path, Repository: "github.com/acme/" + path, Commit: commit}},
		LFSPointerCount: pointers,
	}
}

// shown is what a read returns of manifest: its two members, decoded from JSON.
func shown(manifest *runnercontract.CaptureManifest) map[string]any {
	if manifest == nil {
		return map[string]any{}
	}
	members := map[string]any{"lfs-pointer-count": float64(manifest.LFSPointerCount)}
	if manifest.Submodules != nil {
		list := []any{}
		for _, s := range manifest.Submodules {
			list = append(list, map[string]any{"path": s.Path, "repository": s.Repository, "commit": s.Commit})
		}
		members["submodules"] = list
	}
	return members
}

// uploadWith uploads a snapshot as the executor holding the job token name does, with manifest after its
// archive.
func (f *workItemRunnerFixture) uploadWith(t *testing.T, name, id, commit, manifest string) *httptest.ResponseRecorder {
	t.Helper()
	size := ""
	if manifest != "" {
		size = strconv.Itoa(len(manifest))
	}
	return f.uploadSized(t, name, id, commit, "snapshot of "+commit+manifest, size)
}

func (f *workItemRunnerFixture) uploadSized(t *testing.T, name, id, commit, body, size string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+id+"/snapshot", strings.NewReader(body))
	req.Header.Set("X-Test-Key", name)
	req.Header.Set(runnercontract.HeaderSnapshotCommit, commit)
	if size != "" {
		req.Header.Set(runnercontract.HeaderSnapshotManifestSize, size)
	}
	rec := httptest.NewRecorder()
	f.r.ServeHTTP(rec, req)
	return rec
}

func encoded(t *testing.T, manifest *runnercontract.CaptureManifest) string {
	t.Helper()
	raw, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// manifestReads returns the three reads that show a manifest, as an owner of organization A, each
// reduced to the manifest's members.
func (f *workItemRunnerFixture) manifestReads(t *testing.T) (playbook, sync func(uuid.UUID) map[string]any, version func(string) map[string]any) {
	t.Helper()
	sfx := uuid.NewString()[:8]
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "manifest-" + sfx, Email: "manifest-" + sfx + "@test.local"}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.orgA, UserID: owner.ID}
	team := &models.Team{ID: uuid.New(), OrganizationID: f.orgA, Name: "owners"}
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID}
	for _, row := range []any{owner, member, team, teamMember} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Delete(&models.TeamMember{}, "id = ?", teamMember.ID)
		f.db.Delete(&models.Team{}, "id = ?", team.ID)
		f.db.Delete(&models.OrganizationMember{}, "id = ?", member.ID)
		f.db.Delete(&models.User{}, "id = ?", owner.ID)
	})

	orgs, projects := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	rbacService := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects)
	playbooks := ansiblehandlers.NewPlaybookHandler(repository.NewAnsiblePlaybookRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewAnsibleJobRepository(f.db), repository.NewAnsibleScheduleRepository(f.db), projects, orgs, authService, rbacService,
		nil, nil, repository.NewVCSConnectionRepository(f.db), nil)
	syncs := ansiblehandlers.NewInventorySyncHandler(repository.NewAnsibleInventorySyncRepository(f.db), f.h.inventoryRepo, authService, rbacService)
	versions := terraform.NewConfigurationVersionHandlerV2(repository.NewConfigurationVersionRepository(f.db),
		repository.NewWorkspaceRepository(f.db), authService, nil, rbacService)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("user_id", owner.ID) })
	r.GET("/playbooks/:id", playbooks.GetPlaybookSourceStatus)
	r.GET("/syncs/:sync_id", syncs.Get)
	r.GET("/versions/:id", versions.Get)

	read := func(path string, members ...string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		for _, member := range members {
			body, _ = body[member].(map[string]any)
		}
		if body == nil {
			t.Fatalf("GET %s has no %s: %s", path, strings.Join(members, "."), rec.Body.String())
		}
		got := map[string]any{}
		for _, member := range []string{"submodules", "lfs-pointer-count"} {
			if value, ok := body[member]; ok {
				got[member] = value
			}
		}
		return got
	}
	return func(id uuid.UUID) map[string]any { return read("/playbooks/"+id.String(), "meta", "source-status") },
		func(id uuid.UUID) map[string]any { return read("/syncs/"+id.String(), "data", "attributes") },
		func(id string) map[string]any { return read("/versions/"+id, "data", "attributes") }
}

func TestCapture_Manifest(t *testing.T) {
	f := setupWorkItemRunner(t)
	playbookRead, syncRead, versionRead := f.manifestReads(t)
	want := func(t *testing.T, what string, got map[string]any, manifest *runnercontract.CaptureManifest) {
		t.Helper()
		if !reflect.DeepEqual(got, shown(manifest)) {
			t.Errorf("%s shows %v, want %v", what, got, shown(manifest))
		}
	}
	stored := func(t *testing.T, name, id, commit string, manifest *runnercontract.CaptureManifest) {
		t.Helper()
		text := ""
		if manifest != nil {
			text = encoded(t, manifest)
		}
		if rec := f.uploadWith(t, name, id, commit, text); rec.Code != http.StatusOK {
			t.Fatalf("the upload of %s = %d %s", commit, rec.Code, rec.Body.String())
		}
	}
	refused := func(t *testing.T, name, id string) {
		t.Helper()
		manifest := manifestOf("shared", otherCommit, 1)
		manifest.Submodules[0].Repository = "user:secret@github.com/acme/shared"
		for _, size := range []string{"0", "-1", "x", "7", "99999999999999999999", strconv.Itoa(runnercontract.MaxManifestBytes + 1)} {
			if rec := f.uploadSized(t, name, id, captureCommit, "{}", size); rec.Code != http.StatusBadRequest {
				t.Errorf("an upload that gives its manifest the size %s = %d %s, want 400", size, rec.Code, rec.Body.String())
			}
		}
		if rec := f.uploadSized(t, name, id, captureCommit, "{}", "2"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "empty") {
			t.Errorf("an upload of a manifest alone = %d %s, want 400", rec.Code, rec.Body.String())
		}
		for _, text := range []string{"not a manifest", encoded(t, manifest)} {
			if rec := f.uploadWith(t, name, id, captureCommit, text); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "secret") {
				t.Errorf("an upload with an invalid manifest = %d %s, want 400", rec.Code, rec.Body.String())
			}
		}
	}

	t.Run("a configuration version", func(t *testing.T) {
		run, cv := f.fetchingRun(t, captureCommit, "")
		item := f.captureClaimed(t, run)
		want(t, "a version being fetched", versionRead(cv.ID), nil)
		refused(t, "wi", item.ID)
		first := manifestOf("modules/shared", otherCommit, 2)
		stored(t, "wi", item.ID, captureCommit, first)
		if rec := f.uploadWith(t, "wi", item.ID, captureCommit, encoded(t, manifestOf("modules/other", captureCommit, 9))); rec.Code != http.StatusConflict {
			t.Errorf("a second upload = %d %s, want 409", rec.Code, rec.Body.String())
		}
		f.complete(t, item.ID, "completed", captureCommit)
		want(t, "the version", versionRead(cv.ID), first)
		var version models.ConfigurationVersion
		if err := f.db.First(&version, "id = ?", cv.ID).Error; err != nil {
			t.Fatal(err)
		}
		if archive, err := f.h.storageClient.Get(t.Context(), version.ArchiveKey); err != nil || string(archive) != "snapshot of "+captureCommit {
			t.Errorf("the stored archive reads %q (%v), want it without the manifest", archive, err)
		}
	})

	t.Run("an attempt that another took over", func(t *testing.T) {
		run, cv := f.fetchingRun(t, captureCommit, "")
		item := f.captureClaimed(t, run)
		if err := f.db.Model(&models.WorkItem{}).Where("id = ?", item.ID).UpdateColumn("attempt", max(item.Attempt, 1)+1).Error; err != nil {
			t.Fatal(err)
		}
		late := encoded(t, manifestOf("modules/late", otherCommit, 7))
		if rec := f.uploadWith(t, "wi", item.ID, captureCommit, late); rec.Code != http.StatusForbidden {
			t.Errorf("the first attempt's upload during the second = %d %s, want 403", rec.Code, rec.Body.String())
		}
		want(t, "the version during the second attempt", versionRead(cv.ID), nil)
		if code, tok := f.mintJobToken(t, f.r, f.svc, "a2", item.ID, "wi-second"); code != http.StatusOK || tok.Token == "" {
			t.Fatalf("minting the second attempt's token = %d", code)
		}
		second := manifestOf("modules/shared", otherCommit, 0)
		stored(t, "wi-second", item.ID, captureCommit, second)
		if rec := f.uploadWith(t, "wi", item.ID, captureCommit, late); rec.Code != http.StatusForbidden {
			t.Errorf("the first attempt's upload after the second's = %d %s, want 403", rec.Code, rec.Body.String())
		}
		want(t, "the version", versionRead(cv.ID), second)
	})

	t.Run("a capture that was not asked for submodules", func(t *testing.T) {
		run, cv := f.fetchingRun(t, captureCommit, "")
		item := f.captureClaimed(t, run)
		manifest := &runnercontract.CaptureManifest{}
		stored(t, "wi", item.ID, captureCommit, manifest)
		want(t, "the version", versionRead(cv.ID), manifest)
	})

	t.Run("a launcher that sends none", func(t *testing.T) {
		run, cv := f.fetchingRun(t, captureCommit, "")
		item := f.captureClaimed(t, run)
		stored(t, "wi", item.ID, captureCommit, nil)
		want(t, "the version", versionRead(cv.ID), nil)
	})

	t.Run("a playbook", func(t *testing.T) {
		if err := f.db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).Update("max_concurrent_jobs", 4).Error; err != nil {
			t.Fatal(err)
		}
		playbook := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
		t.Cleanup(func() {
			f.db.Where("playbook_id = ?", playbook.ID).Delete(&models.WorkItem{})
			f.db.Where("playbook_id = ?", playbook.ID).Delete(&models.PlaybookSnapshotUpload{})
		})
		capture := func(name string) models.WorkItem {
			t.Helper()
			if _, err := f.items.RequestPlaybookSnapshot(t.Context(), playbook, "manual"); err != nil {
				t.Fatal(err)
			}
			return f.claimedCapture(t, playbook.ID, name)
		}
		older := capture("older")
		newer := capture("newer")
		refused(t, "newer", newer.ID)
		first, second := manifestOf("roles/old", captureCommit, 1), manifestOf("roles/new", otherCommit, 0)
		stored(t, "newer", newer.ID, otherCommit, second)
		want(t, "a playbook whose capture has not completed", playbookRead(playbook.ID), nil)
		// The same delivery again is accepted and changes nothing, whatever manifest it names.
		stored(t, "newer", newer.ID, otherCommit, manifestOf("roles/again", otherCommit, 5))
		f.completeItem(t, newer.ID, "newer", &runnercontract.WorkResult{Commit: otherCommit})
		want(t, "the playbook", playbookRead(playbook.ID), second)
		stored(t, "older", older.ID, captureCommit, first)
		f.completeItem(t, older.ID, "older", &runnercontract.WorkResult{Commit: captureCommit})
		want(t, "the playbook after an older capture completed", playbookRead(playbook.ID), second)
		if err := f.db.Model(playbook).Update("vcs_repository", "acme/moved").Error; err != nil {
			t.Fatal(err)
		}
		want(t, "a playbook that has another repository", playbookRead(playbook.ID), nil)
	})

	t.Run("an inventory sync", func(t *testing.T) {
		inventory := json.RawMessage(`{"_meta":{"hostvars":{"web1":{}}},"web":{"hosts":["web1"]}}`)
		manifest := manifestOf("group_vars", otherCommit, 0)
		inv, item := f.syncOnPoolA(t, f.vcsConn, "manifest-sync")
		f.completeItem(t, item.ID, "manifest-sync", &runnercontract.WorkResult{Inventory: inventory, Commit: captureCommit, Manifest: manifest})
		first := f.reload(t, item.ID)
		if first.SyncRunID == nil {
			t.Fatal("the sync has no record")
		}
		want(t, "the sync", syncRead(*first.SyncRunID), manifest)

		// A sync whose result names an address with a credential changes nothing.
		next, err := f.items.RequestInventorySync(t.Context(), inv, "manual")
		if err != nil {
			t.Fatal(err)
		}
		f.claim(t, "a1", next.ID, "manifest-next")
		bad := manifestOf("group_vars", captureCommit, 0)
		bad.Submodules[0].Repository = "user:secret@github.com/acme/vars"
		f.completeItem(t, next.ID, "manifest-next", &runnercontract.WorkResult{Inventory: json.RawMessage(`{"_meta":{"hostvars":{}}}`), Commit: otherCommit, Manifest: bad})
		second := f.reload(t, next.ID)
		if second.Status != models.WorkItemStatusFailed || second.SyncRunID == nil {
			t.Fatalf("the sync with an invalid manifest is %s, want it failed", second.Status)
		}
		want(t, "the refused sync", syncRead(*second.SyncRunID), nil)
		want(t, "the sync before it", syncRead(*first.SyncRunID), manifest)
		var hosts []string
		if err := f.db.Model(&models.AnsibleInventoryHost{}).Where("inventory_id = ?", inv.ID).Pluck("name", &hosts).Error; err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(hosts, []string{"web1"}) {
			t.Errorf("the inventory holds %v, want the hosts of the sync before", hosts)
		}
	})
}

// The run's half of AC-08; the playbook's, its waiting job's and the inventory's are in core/services/ansible.
func TestCapture_FailedSubmodulePublishesNothing(t *testing.T) {
	f := setupWorkItemRunner(t)
	run, cv := f.fetchingRun(t, captureCommit, "")
	item := f.captureClaimed(t, run)
	reason := "Submodule `modules/shared` (`github.com/acme/shared`) cannot be read through this repository's connection."
	done := JobCompleteRequest{RunnerID: f.runnerA2.ID.String(), Status: "failed", ErrorMessage: reason, WorkResult: &runnercontract.WorkResult{}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", done); rec.Code != http.StatusOK {
		t.Fatalf("complete = %d %s", rec.Code, rec.Body.String())
	}
	gotRun, gotVersion := f.state(t, run, cv.ID)
	if gotRun.Status != models.RunStatusErrored || !strings.Contains(gotRun.ErrorMessage, reason) {
		t.Errorf("the run is %s with %q, want it errored with the capture's reason", gotRun.Status, gotRun.ErrorMessage)
	}
	if gotVersion.Status != models.ConfigurationVersionStatusErrored || gotVersion.ArchiveKey != "" || !strings.Contains(gotVersion.ErrorMessage, reason) {
		t.Errorf("the configuration version is %s with archive %q and %q, want it errored without one", gotVersion.Status, gotVersion.ArchiveKey, gotVersion.ErrorMessage)
	}
}
