// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
)

// wantRefusal asserts the answer of a request that a queue could not serve in time.
func wantRefusal(t *testing.T, what string, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	var body struct {
		Errors []struct{ Status, Title, Detail string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Errorf("%s: the answer is no JSON: %v", what, err)
	}
	if w.Code != status || w.Header().Get("Retry-After") != "1" || len(body.Errors) != 1 || body.Errors[0].Detail == "" {
		t.Errorf("%s answered %d with Retry-After %q and %s, want %d, 1 and one error", what, w.Code, w.Header().Get("Retry-After"), w.Body, status)
	}
}

// holdKey occupies key in q until the returned function runs or the test ends.
func holdKey(t *testing.T, q *keyqueue.Queue, key string) (release func()) {
	t.Helper()
	held, done, over := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		if err := q.Do(context.Background(), key, func() { close(held); <-done }); err != nil {
			t.Errorf("holding %s: %v", key, err)
		}
	}()
	<-held
	released := false
	release = func() {
		if !released {
			released = true
			close(done)
			<-over
		}
	}
	t.Cleanup(release)
	return release
}

// TestKeyQueue_ReportRefusals proves the report rows of AC-05: a report that cannot be served in time
// is answered 429 and leaves no event, no accounting and no truncation marker.
func TestKeyQueue_ReportRefusals(t *testing.T) {
	queues := v2routes.KeyQueues{JobReports: keyqueue.New("job report", keyqueue.Options{MaxWaiters: 1, Timeout: 400 * time.Millisecond})}
	f := newReportFixture(t, queues)
	// The job is past its log cap, so the first line it accounts also records a truncation marker.
	const before = int64(1) << 40
	if err := f.db.Model(f.job).UpdateColumn("output_bytes", before).Error; err != nil {
		t.Fatal(err)
	}
	key := f.job.ID.String()
	reports := map[string]func() *http.Request{
		"stdout": func() *http.Request { return f.output(f.job, f.jobToken, "stdout", "refused") },
		"a callback event": func() *http.Request {
			return f.output(f.job, f.jobToken, "stdout", `{"_event":"v2_playbook_on_start","_timestamp":"2026-12-26T10:00:00Z"}`)
		},
		"stderr":   func() *http.Request { return f.output(f.job, f.jobToken, "stderr", "refused") },
		"an event": func() *http.Request { return f.event(f.job, f.jobToken, "refused") },
		"a placement with a line": func() *http.Request {
			return f.request(http.MethodPost, "/api/v2/runner/jobs/"+key+"/output", f.jobToken,
				fmt.Sprintf(`{"runner_id":%q,"output":"refused","stream":"stdout","placement":{"image_digest":"refused"}}`, f.runner.ID))
		},
		"a recap": func() *http.Request { return f.output(f.job, f.jobToken, "stdout", recapOf(3)) },
	}
	nothingStored := func(t *testing.T) {
		t.Helper()
		var events int64
		if err := f.db.Model(&models.AnsibleJobEvent{}).Where("job_id = ?", f.job.ID).Count(&events).Error; err != nil {
			t.Fatal(err)
		}
		var job models.AnsibleJob
		if err := f.db.Take(&job, "id = ?", f.job.ID).Error; err != nil {
			t.Fatal(err)
		}
		if job.Placement.ImageDigest != "" || job.HostsTotal != 0 {
			t.Errorf("the job has the image digest %q and %d hosts, want neither", job.Placement.ImageDigest, job.HostsTotal)
		}
		if events != 0 || job.OutputBytes != before || job.OutputTruncatedCounter != 0 {
			t.Errorf("the job has %d events, %d bytes and the truncation marker %d, want none, %d and 0", events, job.OutputBytes, job.OutputTruncatedCounter, before)
		}
	}

	t.Run("when the wait takes too long", func(t *testing.T) {
		release := holdKey(t, queues.JobReports, key)
		defer release()
		for name, req := range reports {
			wantRefusal(t, name, f.serve(req()), http.StatusTooManyRequests)
		}
		nothingStored(t)
	})

	t.Run("when the storage takes too long", func(t *testing.T) {
		release := f.holdCounter(t, f.job)
		defer release()
		for name, req := range reports {
			wantRefusal(t, name, f.serve(req()), http.StatusTooManyRequests)
		}
		nothingStored(t)
	})

	t.Run("when the job's row is held", func(t *testing.T) {
		// An event could be stored beside this lock, but not what follows it on the job.
		tx := f.db.Begin()
		defer tx.Rollback()
		if err := tx.Exec("SELECT id FROM ansible_jobs WHERE id = ? FOR SHARE", f.job.ID).Error; err != nil {
			t.Fatal(err)
		}
		// A report that does not end by itself must not stop the test.
		stuck := time.AfterFunc(5*time.Second, func() { tx.Rollback() })
		defer stuck.Stop()
		for name, req := range reports {
			start := time.Now()
			wantRefusal(t, name, f.serve(req()), http.StatusTooManyRequests)
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("%s held its turn for %v, want an end with the queue's timeout", name, took)
			}
		}
		nothingStored(t)
	})

	t.Run("when the attempt is over by its turn", func(t *testing.T) {
		for name, req := range reports {
			release := holdKey(t, queues.JobReports, key)
			answers := f.serveAll(t, map[string]*http.Request{name: req()})
			eventually(t, "the report waits", func() bool { return queues.JobReports.WaitingFor(key) == 1 })
			if err := f.db.Model(f.job).UpdateColumn("attempt", 2).Error; err != nil {
				t.Fatal(err)
			}
			release()
			if a := answers()[0]; a.Code != http.StatusForbidden {
				t.Errorf("%s of an earlier attempt answered %d: %s", name, a.Code, a.Body)
			}
			if err := f.db.Model(f.job).UpdateColumn("attempt", 1).Error; err != nil {
				t.Fatal(err)
			}
		}
		nothingStored(t)
	})

	t.Run("when too many reports wait", func(t *testing.T) {
		release := holdKey(t, queues.JobReports, key)
		defer release()
		left := make(chan struct{})
		ctx, leave := context.WithCancel(t.Context())
		go func() {
			defer close(left)
			_ = queues.JobReports.Do(ctx, key, func() {})
		}()
		defer func() { leave(); <-left }()
		eventually(t, "the queue is full", func() bool { return queues.JobReports.WaitingFor(key) == 1 })
		for name, req := range reports {
			log := captureLog(t, func() {
				wantRefusal(t, name, f.serve(req()), http.StatusTooManyRequests)
			})
			if !strings.Contains(log, "for "+key+": "+keyqueue.ErrQueueFull.Error()) {
				t.Errorf("want the queue to refuse %s as full, got %s", name, log)
			}
		}
		nothingStored(t)
	})

	t.Run("a client that has gone gets no answer", func(t *testing.T) {
		release := holdKey(t, queues.JobReports, key)
		defer release()
		for name, req := range reports {
			ctx, leave := context.WithCancel(t.Context())
			time.AfterFunc(100*time.Millisecond, leave)
			if w := f.serve(req().WithContext(ctx)); w.Body.Len() != 0 || w.Header().Get("Retry-After") != "" {
				t.Errorf("%s: a client that left was answered %d %s", name, w.Code, w.Body)
			}
		}
		nothingStored(t)
	})

	t.Run("the next report is stored", func(t *testing.T) {
		if w := f.serve(reports["stdout"]()); w.Code != http.StatusOK {
			t.Fatalf("the report answered %d: %s", w.Code, w.Body)
		}
		var job models.AnsibleJob
		if err := f.db.Take(&job, "id = ?", f.job.ID).Error; err != nil {
			t.Fatal(err)
		}
		if want := before + int64(len("refused")); job.OutputBytes != want || job.OutputTruncatedCounter != 2 {
			t.Errorf("the job accounts %d bytes with the marker at %d, want %d and 2", job.OutputBytes, job.OutputTruncatedCounter, want)
		}
	})
}
