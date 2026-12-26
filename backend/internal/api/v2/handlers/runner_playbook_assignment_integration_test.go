// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
)

// pruneSnapshotsOf runs one real cleanup pass over the playbook. A control snapshot that nothing
// references proves that the pass reached it.
func pruneSnapshotsOf(t *testing.T, f *agentPrepFixture, store storage.Client, playbook uuid.UUID) {
	t.Helper()
	now := time.Now().UTC()
	control := models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: playbook, WorkItemID: "wi-control-" + uuid.NewString(), Attempt: 1, Sequence: 1,
		Commit: "control", SHA256: sha256Hex([]byte("control")), SizeBytes: 7, StoredAt: &now,
	}
	if err := f.db.Create(&control).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.PlaybookSnapshotUpload{}, "id = ?", control.ID) })
	key := ansible.PlaybookCaptureKey(playbook, control.ID)
	if err := store.Put(t.Context(), key, []byte("control")); err != nil {
		t.Fatal(err)
	}
	if err := ansible.PrunePlaybookSnapshotsOf(t.Context(), f.db, store, playbook); err != nil {
		t.Fatal(err)
	}
	if err := storage.Probe(t.Context(), store, key); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("the pass kept the unreferenced control snapshot: %v", err)
	}
}

// A claimed job keeps its snapshot when a newer one of the same source replaces it: a repeated download
// returns the same bytes, and a new launch is what takes the replacement (#1616, AC-01).
func TestPlaybookAssignment_ReplacementNeedsNewAnsibleRun(t *testing.T) {
	f := setupWorkItemRunner(t)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached})
	publish := func(token, revision string) {
		t.Helper()
		item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "manual")
		if err != nil {
			t.Fatal(err)
		}
		f.onPool(t, item)
		f.offered(t, "a1")
		f.claim(t, "a1", item.ID, token)
		path := "/api/v2/runner/jobs/" + item.ID
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path+"/snapshot", strings.NewReader(revision))
		req.Header.Set("X-Test-Key", token)
		req.Header.Set(runnercontract.HeaderSnapshotCommit, revision)
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("upload returned %d %s", rec.Code, rec.Body.String())
		}
		done := JobCompleteRequest{RunnerID: f.keyRunner("a1"), Status: "completed", WorkResult: &runnercontract.WorkResult{Commit: revision}}
		if rec := runnerDo(t, f.r, token, http.MethodPost, path+"/complete", done); rec.Code != http.StatusOK {
			t.Fatalf("complete returned %d %s", rec.Code, rec.Body.String())
		}
	}
	publish("first", "original")
	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewProjectRepository(f.db), nil)
	jobs.SetWorkItems(f.items)
	job, err := jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, AgentPoolID: &f.poolA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.QueuedAt == nil {
		t.Fatal("cached job was held despite a published capture")
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", job.ID) })
	f.offered(t, "a1")
	f.claim(t, "a1", job.ID.String(), "ansible")
	base := "/api/v2/runner/jobs/" + job.ID.String()
	capabilities := runnercontract.CapabilityPlaybookSnapshot + "," + runnercontract.CapabilityVerifiedPlaybookSnapshot
	rec := runnerDoAnnouncing(t, f.r, "ansible", base+"/artifacts", capabilities)
	var artifacts struct {
		PlaybookSource runnercontract.PlaybookSource `json:"playbook_source"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &artifacts) != nil {
		t.Fatalf("artifacts returned %d %s", rec.Code, rec.Body.String())
	}
	source := artifacts.PlaybookSource
	if source.Commit != "original" || source.SHA256 != sha256Hex([]byte("original")) || source.Validator == "" {
		t.Fatalf("the job did not receive the first capture's identity: %+v", source)
	}
	path := base + "/playbook-snapshot"
	download := func(validator string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-Key", "ansible")
		req.Header.Set(runnercontract.CapabilitiesHeader, capabilities)
		if validator != "" {
			req.Header.Set("If-Match", validator)
		}
		rec := httptest.NewRecorder()
		f.r.ServeHTTP(rec, req)
		return rec
	}
	for _, validator := range []string{"", `"different-capture"`} {
		if rec := download(validator); rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("wrong or absent validator returned %d %q", rec.Code, rec.Body.String())
		}
	}
	if rec := download(source.Validator); rec.Code != http.StatusOK || rec.Body.String() != "original" {
		t.Fatalf("the initial verified download returned %d %q", rec.Code, rec.Body.String())
	}
	if rec := runnerGet(t, f.r, "ansible", path); rec.Code != http.StatusOK || rec.Body.String() != "original" {
		t.Fatalf("the initial legacy download returned %d %q", rec.Code, rec.Body.String())
	}
	publish("second", "replaced")
	pruneSnapshotsOf(t, f.agentPrepFixture, f.store, pb.ID)
	repeated := runnerDoAnnouncing(t, f.r, "ansible", base+"/artifacts", capabilities)
	var again struct {
		PlaybookSource runnercontract.PlaybookSource `json:"playbook_source"`
	}
	if repeated.Code != http.StatusOK || json.Unmarshal(repeated.Body.Bytes(), &again) != nil {
		t.Fatalf("repeated artifacts returned %d %s", repeated.Code, repeated.Body.String())
	}
	if got := again.PlaybookSource; got.Commit != source.Commit || got.SHA256 != source.SHA256 || got.Validator != source.Validator {
		t.Errorf("after a replacement the job is given %+v, want %+v", got, source)
	}
	for _, rec := range []*httptest.ResponseRecorder{download(source.Validator), runnerGet(t, f.r, "ansible", path)} {
		if rec.Code != http.StatusOK || rec.Body.String() != "original" {
			t.Fatalf("a download after a replacement returned %d %q, want the job's own snapshot", rec.Code, rec.Body.String())
		}
	}
	if rec := download(`"different-capture"`); rec.Code != http.StatusPreconditionFailed {
		t.Errorf("a wrong validator after a replacement returned %d", rec.Code)
	}
	next, err := jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, AgentPoolID: &f.poolA,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", next.ID) })
	if next.SourceCommit != "replaced" {
		t.Errorf("a new launch runs %q, want the replacement", next.SourceCommit)
	}

	// The token of a claim that ended serves neither the artifacts nor the snapshot.
	if err := f.db.Model(&models.AnsibleJob{}).Where("id = ?", job.ID).Updates(map[string]any{"runner_id": f.runnerA2.ID, "attempt": 2}).Error; err != nil {
		t.Fatal(err)
	}
	for _, rec := range []*httptest.ResponseRecorder{download(source.Validator), runnerGet(t, f.r, "ansible", base+"/artifacts")} {
		if rec.Code != http.StatusForbidden {
			t.Errorf("a stale claim got %d %q, want 403", rec.Code, rec.Body.String())
		}
	}
}

// A capture that fails, for a repository over a size limit or without its playbook file, leaves the
// published snapshot as it was: the playbook shows the failed sync and a cached job runs that snapshot.
func TestPlaybookSnapshot_AFailedCaptureKeepsThePublication(t *testing.T) {
	f := setupWorkItemRunner(t)
	cachedAt := time.Now().UTC().Add(-time.Hour)
	pb := f.seedPlaybook(t, playbookSpec{mode: models.PlaybookSourceModeCached, cachedAt: &cachedAt, commit: "good", size: 8})
	key := f.publishFixtureSnapshot(t, pb, f.store, []byte("snapshot"))
	if err := f.db.Model(pb).Updates(map[string]any{"last_snapshot_sequence": pb.PublishedSnapshotSequence, "last_sync_status": "successful"}).Error; err != nil {
		t.Fatal(err)
	}
	published := *pb.PublishedSnapshotID

	item, err := f.items.RequestPlaybookSnapshot(t.Context(), pb, "webhook")
	if err != nil {
		t.Fatal(err)
	}
	f.onPool(t, item)
	f.offered(t, "a1")
	f.claim(t, "a1", item.ID, "wi")
	const reason = "building the playbook snapshot: the repository's content is larger than 32 MiB once compressed"
	failed := JobCompleteRequest{RunnerID: f.keyRunner("a1"), Status: "failed", ErrorMessage: reason, WorkResult: &runnercontract.WorkResult{Commit: "bad"}}
	if rec := runnerDo(t, f.r, "wi", http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/complete", failed); rec.Code != http.StatusOK {
		t.Fatalf("reporting the failure: %d %s", rec.Code, rec.Body.String())
	}

	after := f.reloadPlaybook(t, pb.ID)
	if after.PublishedSnapshotID == nil || *after.PublishedSnapshotID != published || after.CachedCommit != "good" || after.CachedSizeBytes != 8 {
		t.Errorf("the playbook publishes %v at %q (%d bytes), want %s at good (8 bytes)", after.PublishedSnapshotID, after.CachedCommit, after.CachedSizeBytes, published)
	}
	if after.LastSyncStatus != "failed" || !strings.Contains(after.LastSyncError, reason) {
		t.Errorf("the playbook's last sync is %q (%q), want it failed with the capture's reason", after.LastSyncStatus, after.LastSyncError)
	}
	if data, err := f.store.Get(t.Context(), key); err != nil || sha256Hex(data) != sha256Hex([]byte("snapshot")) {
		t.Errorf("the stored snapshot is now %q (%v)", data, err)
	}

	jobs := ansible.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		repository.NewAnsibleInventoryRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db),
		repository.NewProjectRepository(f.db), nil)
	jobs.SetWorkItems(f.items)
	job, err := jobs.LaunchJob(t.Context(), ansible.LaunchJobInput{
		ProjectID: f.projectA, PlaybookID: pb.ID, InventoryID: f.inventory, AgentPoolID: &f.poolA,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Delete(&models.AnsibleJob{}, "id = ?", job.ID) })
	if job.PlaybookSnapshotUploadID == nil || *job.PlaybookSnapshotUploadID != published || job.QueuedAt == nil {
		t.Errorf("a cached job runs snapshot %v, queued at %v, want the kept snapshot %s at once", job.PlaybookSnapshotUploadID, job.QueuedAt, published)
	}
}

type snapshotDeliveryWriter struct {
	gin.ResponseWriter
	beforeBody func()
}

func (w snapshotDeliveryWriter) Write(data []byte) (int, error) {
	if w.Status() == http.StatusOK {
		w.beforeBody()
	}
	return w.ResponseWriter.Write(data)
}

// A publication and a cleanup while a job downloads its snapshot change nothing for that download,
// before and after its final admission (#1616, AC-01).
func TestPlaybookAssignment_PublicationDuringDownload(t *testing.T) {
	for _, afterAdmission := range []bool{false, true} {
		name := "before the admission"
		if afterAdmission {
			name = "after the admission"
		}
		t.Run(name, func(t *testing.T) {
			f := setupAgentPrepFixture(t)
			store := newSnapshotStore()
			now := time.Now().UTC()
			pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "original"})
			f.publishFixtureSnapshot(t, pb, store, []byte("original"))
			job := f.seedSnapshotJob(t, pb, f.runnerA1)

			paused, resume := make(chan struct{}), make(chan struct{})
			pause := sync.OnceFunc(func() {
				close(paused)
				<-resume
			})
			var router *gin.Engine
			if afterAdmission {
				router = f.artifactsRouter(store, func(c *gin.Context) {
					c.Writer = snapshotDeliveryWriter{ResponseWriter: c.Writer, beforeBody: pause}
				})
			} else {
				stalled := runnerDeliveryStorage{Client: store, open: func(ctx context.Context, key string) (io.ReadCloser, error) {
					reader, err := store.GetStream(ctx, key)
					pause()
					return reader, err
				}}
				router = f.artifactsRouter(stalled)
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
				"/api/v2/runner/jobs/"+job.ID.String()+"/playbook-snapshot", nil)
			request.Header.Set("X-Test-Key", "a1")
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				router.ServeHTTP(rec, request)
			}()
			release := sync.OnceFunc(func() { close(resume) })
			defer func() {
				release()
				<-done
			}()
			select {
			case <-paused:
			case <-done:
				t.Fatalf("download ended before pause: %d %s", rec.Code, rec.Body.String())
			case <-time.After(10 * time.Second):
				t.Fatal("download did not reach the pause")
			}
			f.publishFixtureSnapshot(t, pb, store, []byte("replaced"))
			pruneSnapshotsOf(t, f, store, pb.ID)
			release()
			<-done
			if rec.Code != http.StatusOK || rec.Body.String() != "original" {
				t.Fatalf("download returned %d %q, want the job's own snapshot", rec.Code, rec.Body.String())
			}
		})
	}
}
