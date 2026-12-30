// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/stretchr/testify/require"
)

const uploadTestServerTimeout = 600 * time.Millisecond

type uploadChunks struct {
	source   *bytes.Reader
	chunk    int
	interval time.Duration
}

func (r uploadChunks) Read(p []byte) (int, error) {
	if r.source.Len() > 0 {
		time.Sleep(r.interval)
	}
	return r.source.Read(p[:min(len(p), r.chunk)])
}

func slowRunnerUpload(t *testing.T, handler http.Handler, path, key string, data []byte, headers map[string]string) {
	t.Helper()
	// Two chunks take 800 ms to send, beyond both server deadlines.
	body := uploadChunks{source: bytes.NewReader(data), chunk: (len(data) + 1) / 2, interval: 400 * time.Millisecond}
	status, answer := runnerUploadOverHTTP(t, handler, path, key, body, headers)
	require.Equal(t, http.StatusOK, status, "%s", answer)
	require.NotEmpty(t, answer)
}

func runnerUploadOverHTTP(t *testing.T, handler http.Handler, path, key string, body uploadChunks, headers map[string]string) (int, string) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ReadTimeout = uploadTestServerTimeout
	server.Config.WriteTimeout = uploadTestServerTimeout
	server.Start()
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, body)
	require.NoError(t, err)
	req.ContentLength = int64(body.source.Len())
	req.Header.Set("X-Test-Key", key)
	req.Header.Set("Content-Type", "application/octet-stream")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	require.NoError(t, err, "receiving upload acknowledgement past both server deadlines")
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(answer)
}

func setRunnerUploadLimits(t *testing.T, limits uploadLimits) {
	t.Helper()
	previous := runnerArtifactUpload
	runnerArtifactUpload = limits
	t.Cleanup(func() { runnerArtifactUpload = previous })
}

type delayedUploadStore struct {
	*storagetest.Memory
	delay time.Duration
}

func (s delayedUploadStore) Put(ctx context.Context, key string, data []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(s.delay):
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.Memory.Put(ctx, key, data)
	}
}

func TestRunnerUpload_StorageCanOutlastTheLastReadWindow(t *testing.T) {
	for _, readAgain := range []bool{false, true} {
		name := "after EOF"
		if readAgain {
			name = "after a read beyond EOF"
		}
		t.Run(name, func(t *testing.T) {
			const window = 250 * time.Millisecond
			const data = "snapshot"
			store := delayedUploadStore{Memory: storagetest.NewMemory(), delay: 2 * window}
			r := gin.New()
			r.POST("/upload", func(c *gin.Context) {
				limits := uploadLimits{bytesPerWindow: len(data), window: window, total: 4 * time.Second}
				defer limits.start(c)()
				got, err := io.ReadAll(c.Request.Body)
				if err != nil || string(got) != data {
					c.String(http.StatusBadRequest, "reading the snapshot: %q, %v", got, err)
					return
				}
				if readAgain {
					if _, err := c.Request.Body.Read(make([]byte, 1)); err != io.EOF {
						c.String(http.StatusBadRequest, "reading past the snapshot: %v", err)
						return
					}
				}
				if err := store.Put(c.Request.Context(), "snapshot", got); err != nil {
					c.String(http.StatusInternalServerError, "storing the snapshot: %v", err)
					return
				}
				c.String(http.StatusOK, "stored")
			})
			code, answer := runnerUploadOverHTTP(t, r, "/upload", "", uploadChunks{source: bytes.NewReader([]byte(data)), chunk: len(data)}, nil)
			require.Equal(t, http.StatusOK, code, answer)
			require.Equal(t, "stored", answer)
			stored, err := store.Get(t.Context(), "snapshot")
			require.NoError(t, err)
			require.Equal(t, data, string(stored))
		})
	}
}
