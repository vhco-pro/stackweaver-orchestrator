// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage"
)

// endingReader runs atEnd when the body is read out, and then answers err.
type endingReader struct {
	io.Reader
	atEnd func()
	err   error
}

func (r endingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.atEnd()
		return n, r.err
	}
	return n, err
}

// A caller that hangs up, or breaks its upload off, is counted: the preparation ends after a few.
func TestPreparationUploadsBrokenOff(t *testing.T) {
	// The archive lacks the unit's directory, so only the hang-up could spare the preparation.
	archive := preparedArchive(t, "main.tf")
	for name, send := range map[string]func(t *testing.T, f *workItemRunnerFixture, id string){
		"a caller that hangs up after the body": func(t *testing.T, f *workItemRunnerFixture, id string) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.uploadPrepared(t, id, archive, `{"units":[{"name":"a","directory":"missing"}]}`, func(req *http.Request) {
				*req = *req.WithContext(ctx)
				req.Body = io.NopCloser(endingReader{Reader: req.Body, atEnd: cancel, err: io.EOF})
			})
		},
		"a body that breaks off": func(t *testing.T, f *workItemRunnerFixture, id string) {
			f.uploadPrepared(t, id, archive, "", func(req *http.Request) {
				req.Body = io.NopCloser(endingReader{Reader: req.Body, atEnd: func() {}, err: io.ErrUnexpectedEOF})
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupWorkItemRunner(t)
			r := f.claimedPreparation(t)
			// The first is a content refusal where the whole body arrived before the hang-up.
			send(t, f, r.item.ID)
			for i := 1; i < maxBrokenUploads; i++ {
				if got := f.preparationState(t, r); got != waitingState {
					t.Fatalf("after %d: %s, want %s", i, got, waitingState)
				}
				send(t, f, r.item.ID)
			}
			if got := f.preparationState(t, r); !strings.Contains(got, "broke off") {
				t.Errorf("after %d: %s, want the run failed", maxBrokenUploads, got)
			}
		})
	}
}

// An upload that does not keep its pace gives its place up and counts as broken off.
func TestPreparationUploadTooSlow(t *testing.T) {
	pace := preparationUploadPace
	preparationUploadPace.Window = 300 * time.Millisecond
	t.Cleanup(func() { preparationUploadPace = pace })
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	server := httptest.NewServer(f.r)
	body, writer := io.Pipe()
	// The server waits for its handlers to close, so the body ends first.
	defer func() {
		_ = writer.Close()
		server.CloseClientConnections()
		server.Close()
	}()
	go func() { _, _ = writer.Write([]byte{0x1f}) }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// The client returns only once its body ends.
	context.AfterFunc(ctx, func() { _ = writer.Close() })
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v2/runner/jobs/"+r.item.ID+"/snapshot", body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 1 << 20
	req.Header.Set("X-Test-Key", "wp")
	started := time.Now()
	if response, err := server.Client().Do(req); err == nil {
		_ = response.Body.Close()
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("a stalled upload held its place for %v", took)
	}
	var broken int
	for range 50 {
		if err := f.db.Model(&models.Preparation{}).Where("id = ?", r.p.ID).Select("broken_uploads").Scan(&broken).Error; err != nil {
			t.Fatal(err)
		}
		if broken == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("%d broken uploads counted, want 1", broken)
}

// lockProbeStore asks, while an object is written, whether the work item is locked.
type lockProbeStore struct {
	*snapshotStore
	probe func()
}

func (s lockProbeStore) PutStream(ctx context.Context, key string, r io.Reader, size int64) error {
	s.probe()
	return s.snapshotStore.PutStream(ctx, key, r, size)
}

// Sealing and storing take as long as the archive is large, and hold no lock meanwhile.
func TestPreparationUploadStoresOutsideItsTransaction(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	probed := false
	f.h.storageClient = lockProbeStore{snapshotStore: f.store, probe: func() {
		probed = true
		var id string
		if err := f.db.Raw("SELECT id FROM work_items WHERE id = ? FOR UPDATE NOWAIT", r.item.ID).Scan(&id).Error; err != nil {
			t.Errorf("the work item is locked while the archive is stored: %v", err)
		}
	}}
	rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), "")
	if rec.Code != http.StatusOK || !probed {
		t.Errorf("%d %s, stored %v", rec.Code, bytes.TrimSpace(rec.Body.Bytes()), probed)
	}
}

// failingStore writes the object and then says it did not.
type failingStore struct{ *snapshotStore }

func (s failingStore) PutStream(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := s.snapshotStore.PutStream(ctx, key, r, size); err != nil {
		return err
	}
	return errors.New("the answer of the storage was lost")
}

// An attempt is recorded before it costs anything, so one that kills the API counts as well.
func TestPreparationUploadCountsBeforeTheWork(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	attempts := func() (n int) {
		t.Helper()
		if err := f.db.Model(&models.Preparation{}).Where("id = ?", r.p.ID).Select("broken_uploads").Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	during := -1
	f.h.storageClient = lockProbeStore{snapshotStore: f.store, probe: func() { during = attempts() }}
	if rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), ""); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if during != 1 || attempts() != 0 {
		t.Errorf("%d counted while storing and %d after, want 1 and 0", during, attempts())
	}
}

// After the API died with its uploads as often as a sender may break off, no further one is taken.
func TestPreparationUploadAfterCrashes(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	if err := f.db.Model(&models.Preparation{}).Where("id = ?", r.p.ID).Update("broken_uploads", maxBrokenUploads).Error; err != nil {
		t.Fatal(err)
	}
	if rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), ""); rec.Code != http.StatusConflict {
		t.Errorf("%d %s, want 409", rec.Code, rec.Body.String())
	}
	if got := f.preparationState(t, r); !strings.Contains(got, "broke off") {
		t.Errorf("got %s, want the run failed", got)
	}
}

// A storage that fails may have written the object: it is removed, and the sender is not blamed.
func TestPreparationUploadWhoseStorageFails(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	before := f.objects(t)
	f.h.storageClient = failingStore{f.store}
	if rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("%d %s, want 500", rec.Code, rec.Body.String())
	}
	if got := f.objects(t); len(got) != len(before) {
		t.Errorf("the object stayed: %v", got)
	}
	var n int
	if err := f.db.Model(&models.Preparation{}).Where("id = ?", r.p.ID).Select("broken_uploads").Scan(&n).Error; err != nil || n != 0 {
		t.Errorf("%d counted, %v", n, err)
	}
}

// The answer of an upload that took longer than the server gives an ordinary request still arrives.
func TestPreparationUploadLongerThanTheServersWriteTimeout(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	server := httptest.NewUnstartedServer(f.r)
	server.Config.WriteTimeout = 500 * time.Millisecond
	server.Start()
	defer server.Close()
	archive := preparedArchive(t, "main.tf")
	body, writer := io.Pipe()
	go func() {
		_, _ = writer.Write(archive[:1])
		time.Sleep(time.Second)
		_, _ = writer.Write(archive[1:])
		_ = writer.Close()
	}()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v2/runner/jobs/"+r.item.ID+"/snapshot", body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(archive))
	req.Header.Set("X-Test-Key", "wp")
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Errorf("%d, want 200", response.StatusCode)
	}
}

// A sealed archive takes memory, so an installation accepts them up to a size.
func TestPreparationUploadOverTheSealedSize(t *testing.T) {
	f := setupWorkItemRunner(t)
	r := f.claimedPreparation(t)
	f.h.storageClient = storage.NewSealed(f.store, plainSealer{}, storage.SealRule{Prefix: "configuration-versions/", Suffix: "/config.tar.gz", MaxBytes: 64})
	rec := f.uploadPrepared(t, r.item.ID, preparedArchive(t, "main.tf"), "")
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE") {
		t.Errorf("%d %s, want 413 naming the setting", rec.Code, rec.Body.String())
	}
	if got := f.preparationState(t, r); !strings.HasPrefix(got, `run errored`) {
		t.Errorf("got %s", got)
	}
}

// plainSealer stands in for the encryption.
type plainSealer struct{}

func (plainSealer) EncryptAtRest(data []byte) ([]byte, error) { return data, nil }

func (plainSealer) DecryptAtRest(data []byte, _ func([]byte) bool) ([]byte, error) { return data, nil }

// The uploads of a configuration are sealed like the prepared files, and held to the same size.
func TestConfigurationUploadOverTheSealedSize(t *testing.T) {
	sealed := storage.NewSealed(newSnapshotStore(), plainSealer{}, storage.SealRule{Prefix: "configuration-versions/", Suffix: "/config.tar.gz", MaxBytes: 16})
	f := setupWorkItemRunner(t)
	f.h.storageClient = sealed
	run, _ := f.toolRun(t, nil)
	item := f.captureClaimed(t, run)
	rec := f.uploadWith(t, "wi", item.ID, captureCommit, typescriptManifest(t))
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "STACKWEAVER_SEALED_ARCHIVE_MAX_SIZE") {
		t.Errorf("%d %s, want 413 naming the setting", rec.Code, rec.Body.String())
	}
}
