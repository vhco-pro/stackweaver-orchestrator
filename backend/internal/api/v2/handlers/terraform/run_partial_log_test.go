// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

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

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type unavailableRunLogStore struct {
	*storagetest.Memory
}

func (s unavailableRunLogStore) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("object storage unavailable")
}

func TestFetchPhaseLogs_DistinguishesArchiveOutageFromMissingLog(t *testing.T) {
	run := &models.Run{ID: "run-1", Status: models.RunStatusApplied}
	for _, tt := range []struct {
		name  string
		store storage.Client
		want  int
	}{
		{"missing archive", storagetest.NewMemory(), http.StatusOK},
		{"archive unavailable", unavailableRunLogStore{storagetest.NewMemory()}, http.StatusServiceUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := &RunHandlerV2{storageClient: tt.store}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			if _, _, ok := h.fetchPhaseLogs(c, run, "apply", 0, 0, nil); ok {
				t.Fatal("returned log bytes without an archive")
			}
			if rec.Code != tt.want {
				t.Fatalf("reading apply logs: HTTP %d %q, want %d", rec.Code, rec.Body.String(), tt.want)
			}
		})
	}
}

func TestFetchPhaseLogs_RedisTailDuringArchiveOutage(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	live := logbuffer.NewRedisLogBuffer(client)
	h := &RunHandlerV2{logBufferService: live, storageClient: unavailableRunLogStore{storagetest.NewMemory()}}
	run := &models.Run{ID: "run-1", Status: models.RunStatusPlanning}
	if _, err := live.AppendCapped(t.Context(), uuid.New(), run.ID, "plan", "one", logbuffer.Limits{MaxBytes: 1000, TailBytes: 100}); err != nil {
		t.Fatal(err)
	}

	read := func(phase string, offset int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		if log, size, ok := h.fetchPhaseLogs(c, run, phase, offset, 0, nil); ok {
			c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
		}
		return rec
	}
	if rec := read("plan", len("\x02one\n")); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("reading the live plan tail: HTTP %d %q, want empty HTTP 200", rec.Code, rec.Body.String())
	}
	run.Status = models.RunStatusErrored
	if rec := read("plan", len("\x02one\n")); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("reading the ended plan tail: HTTP %d %q, want HTTP 503", rec.Code, rec.Body.String())
	}
	run.Status = models.RunStatusPlanning
	mr.FlushAll()
	if rec := read("plan", len("\x02one\n")); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("reading without a live plan: HTTP %d %q, want HTTP 503", rec.Code, rec.Body.String())
	}

	if _, err := live.AppendCapped(t.Context(), uuid.New(), run.ID, "apply", "one", logbuffer.Limits{MaxBytes: 1000, TailBytes: 100}); err != nil {
		t.Fatal(err)
	}
	if err := live.Finalize(t.Context(), run.ID, "apply"); err != nil {
		t.Fatal(err)
	}
	run.Status = models.RunStatusApplied
	const finalLog = "\x02one\n\x03"
	if rec := read("apply", 0); rec.Code != http.StatusOK || rec.Body.String() != finalLog {
		t.Fatalf("reading the finalized apply log: HTTP %d %q, want HTTP 200 with %q", rec.Code, rec.Body.String(), finalLog)
	}
	if rec := read("apply", len(finalLog)); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("reading the finalized apply tail: HTTP %d %q, want empty HTTP 200", rec.Code, rec.Body.String())
	}
}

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
		log, _, ok := h.fetchPhaseLogs(c, run, "apply", offset, 0, nil)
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

func TestFetchPhaseLogs_RangesArchivedLogs(t *testing.T) {
	const archived = "the whole log"
	longArchive := archived + strings.Repeat("later output\n", 24<<10)
	for _, tc := range []struct {
		name, phase, header, want string
		offset, limit             int
		partial, long             bool
	}{
		{name: "early plan window", phase: "plan", offset: 4, limit: 5, header: "bytes=4-8", want: "whole", long: true},
		{name: "early apply window", phase: "apply", offset: 4, limit: 5, header: "bytes=4-8", want: "whole", long: true},
		{name: "open-ended window", phase: "apply", offset: 4, header: "bytes=4-", want: "whole log"},
		{name: "final probe", phase: "apply", offset: len(archived), limit: 5, header: "bytes=13-17"},
		{name: "partial archive window", phase: "apply", offset: 4, limit: 5, header: "bytes=4-8", want: "whole", partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := &models.Run{ID: "run-1", Status: models.RunStatusErrored}
			const bucket = "logs"
			key := models.RunLogKey(run.ID, tc.phase)
			if tc.partial {
				key = models.RunPartialLogKey(run.ID, tc.phase)
			}
			content := archived
			if tc.long {
				content = longArchive
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && r.URL.Path == "/"+bucket {
					return
				}
				// The first bytes tell a finalized log from a live one.
				if got := r.Header.Get("Range"); got != tc.header && got != "bytes=0-7" {
					t.Errorf("storage range = %q, want %q", got, tc.header)
				}
				if r.URL.Path != "/"+bucket+"/"+key {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
					return
				}
				http.ServeContent(w, r, tc.phase+".log", time.Time{}, strings.NewReader(content))
			}))
			t.Cleanup(server.Close)

			client, err := storage.NewS3Client(t.Context(), storage.S3Config{
				Endpoint: strings.TrimPrefix(server.URL, "http://"), Region: "garage",
				AccessKeyID: "fixture", SecretAccessKey: "fixture", Bucket: bucket,
				ForcePathStyle: true, RequireExistingBucket: true,
			})
			require.NoError(t, err)
			h := &RunHandlerV2{storageClient: storage.NewSealed(client, nil, storage.ArtifactSealRules()...)}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			log, size, ok := h.fetchPhaseLogs(c, run, tc.phase, tc.offset, tc.limit, nil)
			require.True(t, ok)
			require.EqualValues(t, len(tc.want), size)
			got, err := io.ReadAll(log)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(got))
		})
	}
}

// failingStore answers every read with an error that is not storage.ErrNotFound.
type failingStore struct{ *storagetest.Memory }

func (failingStore) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("storage is down")
}

// The page of a run asks for its log every two seconds, also before there is one. That is no news, so
// it is logged at debug level only; a storage failure still shows.
func TestFetchPhaseLogs_LogsAMissingLogOnlyAtDebugLevel(t *testing.T) {
	for _, tc := range []struct {
		name, level, want string
		code              int
		handler           RunHandlerV2
	}{
		{name: "missing at info", level: "info", code: http.StatusOK, handler: RunHandlerV2{storageClient: storagetest.NewMemory()}},
		{name: "missing at debug", level: "debug", want: "run-1 has no apply log yet", code: http.StatusOK, handler: RunHandlerV2{storageClient: storagetest.NewMemory()}},
		{name: "storage failure at info", level: "info", want: "storage is down", code: http.StatusServiceUnavailable, handler: RunHandlerV2{storageClient: failingStore{storagetest.NewMemory()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			logger.InitWithOptions(logger.Options{Level: tc.level, Output: &out})
			t.Cleanup(func() { logger.Init("") })
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			_, _, ok := tc.handler.fetchPhaseLogs(c, &models.Run{ID: "run-1", Status: models.RunStatusApplying}, "apply", 0, 0, nil)
			if ok || rec.Code != tc.code || (rec.Body.Len() == 0) != (tc.code == http.StatusOK) {
				t.Errorf("answered %d %q, want %d, empty only for a 200", rec.Code, rec.Body, tc.code)
			}
			if got := out.String(); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("logged %q, want %q", got, tc.want)
			}
		})
	}
}
