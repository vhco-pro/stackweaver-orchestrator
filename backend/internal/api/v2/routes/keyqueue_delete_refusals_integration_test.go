// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
)

// TestKeyQueue_DeleteRefusals proves the delete rows of AC-05: a delete that cannot get its turn in
// time is answered 503 and deletes nothing, and one whose client has gone does nothing at all.
func TestKeyQueue_DeleteRefusals(t *testing.T) {
	limits := keyqueue.Options{MaxWaiters: 1, Timeout: 400 * time.Millisecond}
	queues := v2routes.KeyQueues{InventoryDeletes: keyqueue.New("inventory delete", limits), ConnectionRemovals: keyqueue.New("VCS connection removal", limits)}
	f := newDeleteFixture(t, queues)
	for _, kind := range deleteKinds {
		for name, query := range map[string]string{"a delete": "", "the other delete": kind.other} {
			t.Run(kind.name+" "+name, func(t *testing.T) {
				q, d := kind.queue(queues), kind.seed(f, t)
				release := holdKey(t, q, d.id.String())
				wantRefusal(t, "a delete that waited too long", f.serve(f.remove(d.path+query)), http.StatusServiceUnavailable)

				ctx, leave := context.WithCancel(t.Context())
				go func() {
					defer leave()
					for q.WaitingFor(d.id.String()) == 0 && t.Context().Err() == nil {
						time.Sleep(time.Millisecond)
					}
				}()
				if w := f.serve(f.remove(d.path + query).WithContext(ctx)); w.Body.Len() != 0 || w.Header().Get("Retry-After") != "" {
					t.Errorf("a client that left was answered %d %s", w.Code, w.Body)
				}

				waiting, stop := context.WithCancel(t.Context())
				left := make(chan struct{})
				go func() {
					defer close(left)
					_ = q.Do(waiting, d.id.String(), func() {})
				}()
				eventually(t, "the queue is full", func() bool { return q.WaitingFor(d.id.String()) == 1 })
				log := captureLog(t, func() {
					wantRefusal(t, "a delete behind a full queue", f.serve(f.remove(d.path+query)), http.StatusServiceUnavailable)
				})
				if !strings.Contains(log, "for "+d.id.String()+": "+keyqueue.ErrQueueFull.Error()) {
					t.Errorf("want the queue to refuse the delete as full, got %s", log)
				}
				stop()
				<-left
				if !f.exists(t, d) {
					t.Error("a refused delete removed the record")
				}
				release()

				// The delete itself has no such limit: it may wait longer than that for its lock.
				free := f.holdSyncs(t, d)
				time.AfterFunc(time.Second, free)
				if w := f.serve(f.remove(d.path + query)); w.Code != http.StatusNoContent || f.exists(t, d) {
					t.Errorf("the next delete answered %d: %s", w.Code, w.Body)
				}
			})
		}
	}
}
