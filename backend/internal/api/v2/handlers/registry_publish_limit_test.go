// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

type registryPublishBody struct {
	io.ReadCloser
	beforeRead func()
	reads      int
}

func (b *registryPublishBody) Read(p []byte) (int, error) {
	b.reads++
	if b.reads == 1 {
		b.beforeRead()
	}
	return b.ReadCloser.Read(p)
}

// holdRegistryUpload keeps the handler in its first read until the test releases it.
func holdRegistryUpload(t *testing.T, handler http.Handler, req *http.Request) {
	t.Helper()
	entered, finish := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	req.Body = &registryPublishBody{ReadCloser: req.Body, beforeRead: func() {
		close(entered)
		<-finish
	}}
	go func() {
		defer close(done)
		serveRegistryPublish(handler, req)
	}()
	t.Cleanup(func() {
		unblock()
		<-done
	})
	select {
	case <-entered:
	case <-done:
		t.Fatal("publish returned before reading its body")
	case <-time.After(5 * time.Second):
		t.Fatal("publish did not start reading its body")
	}
}

func checkRegistryPublishBusy(t *testing.T, handler http.Handler, req *http.Request) {
	t.Helper()
	body := &registryPublishBody{ReadCloser: req.Body, beforeRead: func() {}}
	req.Body = body
	got := serveRegistryPublish(handler, req)
	if got.Code != http.StatusServiceUnavailable || got.Header().Get("Retry-After") != "5" || body.reads != 0 {
		t.Errorf("publish returned %d, Retry-After %q, with %d body reads; want 503, Retry-After 5, and an unread body",
			got.Code, got.Header().Get("Retry-After"), body.reads)
	}
}

func TestRegistryPublishLimit_Admission(t *testing.T) {
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "")
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES_PER_ORGANIZATION", "")
	limiter := NewRegistryPublishLimiter()
	db := setupTestDB(t)
	a, b := setupRegistryStoragePublish(t, db), setupRegistryStoragePublish(t, db)
	store := storagetest.NewMemory()
	routeA, routeB := a.router(db, store, limiter), b.router(db, store, limiter)
	capture := setupModuleCapture(t)
	capture.h.SetRegistryPublishLimiter(limiter)
	removeRegistryDisposals(t, capture.db, capture.orgA)
	item := capture.claimedCapture(t, "v1.0.0", "wi")
	moduleA, moduleB := a.module(t, "limited"), b.module(t, "limited")
	provider := a.provider(t, "limited")
	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	platform, _ := a.providerRequest(t, provider, "amd64", []byte("binary"), false)
	holdRegistryUpload(t, routeA, a.moduleRequest(t, moduleA, "1.0.0", archive))
	holdRegistryUpload(t, routeA, platform)
	checkRegistryPublishBusy(t, routeA, a.moduleRequest(t, moduleA, "1.0.1", archive))

	outsider := *a
	outsider.user = createRegistryTestUser(t, db)
	if got := serveRegistryPublish(outsider.router(db, store, limiter), a.moduleRequest(t, moduleA, "1.0.2", archive)); got.Code != http.StatusForbidden {
		t.Errorf("saturated organization answered outsider with %d, want 403", got.Code)
	}
	if got := serveRegistryPublish(routeB, b.moduleRequest(t, moduleB, "1.0.0", archive)); got.Code != http.StatusCreated {
		t.Fatalf("the other organization's publish returned %d %s", got.Code, got.Body)
	}
	holdRegistryUpload(t, routeB, b.moduleRequest(t, moduleB, "1.0.1", archive))
	holdRegistryUpload(t, routeB, b.moduleRequest(t, moduleB, "1.0.2", archive))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", bytes.NewReader(archive))
	req.Header.Set("X-Test-Key", "wi")
	req.Header.Set(runnercontract.HeaderSnapshotCommit, captureCommit)
	checkRegistryPublishBusy(t, capture.r, req)
}

func TestRegistryPublishLimit_ReleasesAfterEachOutcome(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	module := f.module(t, "released")
	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	store := storagetest.NewMemory()
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "1")
	limiter := NewRegistryPublishLimiter()
	router := f.router(f.db, store, limiter)
	for _, outcome := range []struct {
		name, version string
		want          int
		read          func()
	}{
		{name: "success", version: "1.0.0", want: http.StatusCreated},
		{name: "refusal", version: "1.0.1", want: http.StatusUnprocessableEntity},
		{name: "broken body", version: "1.0.2", want: http.StatusBadRequest},
		{name: "panic", version: "1.0.3", read: func() { panic("test read panic") }},
	} {
		t.Run(outcome.name, func(t *testing.T) {
			req := f.moduleRequest(t, module, outcome.version, archive)
			switch outcome.name {
			case "refusal":
				setRegistryTestLimit(t, f.db, f.org.ID, 1)
				defer setRegistryTestLimit(t, f.db, f.org.ID, 0)
			case "broken body":
				req.Body = failingRegistryPublishBody{}
			case "panic":
				req.Body = &registryPublishBody{ReadCloser: req.Body, beforeRead: outcome.read}
				defer func() {
					if got := recover(); got != "test read panic" {
						t.Errorf("recovered %v, want the body reader's panic", got)
					}
				}()
			}
			if got := serveRegistryPublish(router, req); got.Code != outcome.want {
				t.Errorf("publish returned %d %s, want %d", got.Code, got.Body, outcome.want)
			}
		})
		checkRegistryPublishPlaceReturned(t, limiter, f.org.ID)
	}
}

type failingRegistryPublishBody struct{}

func (failingRegistryPublishBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failingRegistryPublishBody) Close() error             { return nil }

type stalledRegistryStorage struct {
	storage.Client
	err error
}

func (s *stalledRegistryStorage) PutStream(ctx context.Context, _ string, _ io.Reader, _ int64) error {
	<-ctx.Done()
	s.err = ctx.Err()
	return s.err
}

func TestRegistryPublishLimit_DeadlineCleansTemporaryFiles(t *testing.T) {
	f := setupModuleCapture(t)
	removeRegistryDisposals(t, f.db, f.orgA)
	item := f.claimedCapture(t, "v1.0.0", "wi")
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	store := &stalledRegistryStorage{Client: f.store}
	f.h.SetModulePublisher(registryCapturePublisher(f, store))

	archive := moduleTarball(t, "output \"id\" { value = \"test\" }\n")
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "1")
	limiter := NewRegistryPublishLimiter()
	limiter.deadline = time.Second
	f.h.SetRegistryPublishLimiter(limiter)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", bytes.NewReader(archive))
	req.Header.Set("X-Test-Key", "wi")
	req.Header.Set(runnercontract.HeaderSnapshotCommit, captureCommit)
	got := serveRegistryPublish(f.r, req)
	if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "context deadline exceeded") || !errors.Is(store.err, context.DeadlineExceeded) {
		t.Errorf("stalled write returned %d %s with storage error %v", got.Code, got.Body, store.err)
	}
	checkRegistryPublishPlaceReturned(t, limiter, f.orgA)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Errorf("the publish left temporary files %v, read error %v", files, err)
	}
}

func registryCapturePublisher(f *moduleCaptureFixture, store storage.Client) *registry.ModulePublisher {
	return registry.NewModulePublisher(repository.NewModuleRepository(f.db), f.versions,
		repository.NewOrganizationRepository(f.db), repository.NewVCSConnectionRepository(f.db), store)
}

func checkRegistryPublishPlaceReturned(t *testing.T, limiter *RegistryPublishLimiter, orgID uuid.UUID) {
	t.Helper()
	release, ok := limiter.tryAcquire(orgID)
	if !ok {
		t.Fatal("the publish did not give back its place")
	}
	release()
}

func TestRegistryPublishLimit_DeadlineInterruptsBodyRead(t *testing.T) {
	f := setupRegistryStoragePublish(t, setupTestDB(t))
	module := f.module(t, "stalled")
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "1")
	limiter := NewRegistryPublishLimiter()
	limiter.deadline = 250 * time.Millisecond
	srv := httptest.NewServer(f.router(f.db, storagetest.NewMemory(), limiter))
	defer srv.Close()
	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v2/organizations/%s/registry/modules/%s/aws/versions", f.org.Name, module.Name)
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: multipart/form-data; boundary=blocked\r\nContent-Length: 100\r\n\r\n", path); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the deadline did not interrupt the read of the stalled body: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("stalled body returned %d, want 400", response.StatusCode)
	}
	checkRegistryPublishPlaceReturned(t, limiter, f.org.ID)
}
