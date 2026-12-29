// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestClientRegistryCapture_RetriesARefusedUpload(t *testing.T) {
	f := setupModuleCapture(t)
	removeRegistryDisposals(t, f.db, f.orgA)
	item := f.claimedCapture(t, "v1.0.0", "wi")
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "1")
	limiter := NewRegistryPublishLimiter()
	f.h.SetRegistryPublishLimiter(limiter)
	release, ok := limiter.tryAcquire(f.orgA)
	if !ok {
		t.Fatal("could not occupy the only publish place")
	}
	defer release()

	var attempts atomic.Int32
	type refusal struct {
		status int
		expect string
		reads  int
	}
	refused := make(chan refusal, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Test-Key", strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if attempts.Add(1) != 1 {
			f.r.ServeHTTP(w, r)
			return
		}
		body := &registryPublishBody{ReadCloser: r.Body, beforeRead: func() {}}
		r.Body = body
		response := &registryCaptureResponse{ResponseWriter: w}
		f.r.ServeHTTP(response, r)
		refused <- refusal{response.status, r.Header.Get("Expect"), body.reads}
		release()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := executor.NewClient(srv.URL, "wi", f.runnerA2.ID.String())
	archive := moduleTarballWithAsset(t, 4<<20)
	if err := client.UploadSnapshot(ctx, item.ID, captureCommit, "", runnercontract.CaptureManifest{}, archive); err != nil {
		t.Errorf("uploading a capture through a busy replica: %v", err)
	}
	select {
	case got := <-refused:
		if got.status != http.StatusServiceUnavailable || got.expect != "100-continue" || got.reads != 0 {
			t.Errorf("refused upload returned %d for Expect %q after %d body reads, want 503 for 100-continue without reading", got.status, got.expect, got.reads)
		}
	default:
		t.Fatal("the server did not see the refused attempt")
	}
	if got := attempts.Load(); got != 2 {
		t.Errorf("the client tried %d times, want one refusal and one publish", got)
	}
	f.published(t, "1.0.0")
}

type registryCaptureResponse struct {
	http.ResponseWriter
	status int
}

func (w *registryCaptureResponse) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
