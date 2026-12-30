// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/redis/go-redis/v9"
)

// A live log is answered with its length. When it leaves Redis halfway, the reader gets an error and
// not a shorter log that looks whole: it would go on from the wrong byte.
func TestFetchPhaseLogs_ALogThatExpiresHalfwayIsNotWhole(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	h := &RunHandlerV2{logBufferService: logbuffer.NewRedisLogBuffer(client), storageClient: storagetest.NewMemory()}
	want := strings.Repeat("0123456789abcde\n", 3<<20/16)
	expire := false
	r := gin.New()
	r.GET("/", func(c *gin.Context) {
		log, size, ok := h.fetchPhaseLogs(c, &models.Run{ID: "run-1"}, "plan", 0, 0, nil)
		if !ok {
			return
		}
		if expire {
			mr.FlushAll()
		}
		c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
	})
	server := httptest.NewServer(r)
	t.Cleanup(server.Close)
	read := func() (string, int64, error) {
		t.Helper()
		if err := mr.Set("run:logs:run-1:plan", want); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		return string(body), res.ContentLength, err
	}

	if got, size, err := read(); err != nil || got != want || size != int64(len(want)) {
		t.Errorf("read %d of %d bytes, announced %d: %v", len(got), len(want), size, err)
	}
	expire = true
	if got, _, err := read(); err == nil {
		t.Errorf("a log that expired halfway reads as a whole one of %d bytes", len(got))
	}
}
