// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/redis/go-redis/v9"
)

// The partial log of a phase is read once the phase is over and nothing better exists. A reader that has
// caught up with a re-queued apply gets no bytes from it: they would end with ETX, at which it stops.
func TestFetchPhaseLogs_ReadsAPartialLogOnlyOfAnEndedPhase(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	live := logbuffer.NewRedisLogBuffer(client)
	store := storagetest.NewMemory()
	h := &RunHandlerV2{logBufferService: live, storageClient: store}
	run := &models.Run{ID: "run-1", Status: models.RunStatusErrored}
	read := func(offset int) string {
		t.Helper()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		log, _, ok := h.fetchPhaseLogs(c, run, "apply", offset, 0)
		if !ok {
			if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
				t.Fatalf("answered %d %q", rec.Code, rec.Body)
			}
			return ""
		}
		logs, err := io.ReadAll(log)
		if err != nil {
			t.Fatal(err)
		}
		return string(logs)
	}

	if _, err := live.AppendCapped(t.Context(), uuid.New(), run.ID, "apply", "one", logbuffer.Limits{MaxBytes: 1000, TailBytes: 100}); err != nil {
		t.Fatal(err)
	}
	if err := live.CopyUnended(t.Context(), run.ID, "apply", store); err != nil {
		t.Fatal(err)
	}
	run.Status = models.RunStatusApplying
	if got := read(len("\x02one\n")); got != "" {
		t.Errorf("a reader at the end of a re-queued apply got %q, want nothing", got)
	}

	mr.FlushAll()
	if got := read(0); got != "" {
		t.Errorf("an apply that started again reads %q, want nothing", got)
	}
	run.Status = models.RunStatusErrored
	if got, want := read(0), "\x02one\n\x03"; got != want {
		t.Errorf("the log of a lost apply reads %q, want %q", got, want)
	}
	if err := store.Put(t.Context(), models.RunLogKey(run.ID, "apply"), []byte("the whole log")); err != nil {
		t.Fatal(err)
	}
	if got := read(0); got != "the whole log" {
		t.Errorf("read %q, want the archive", got)
	}
}
