// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
)

// TestKeyQueue_DeliveryBudget proves that a delivery for which the replica or its organization has no room
// is refused whole and recorded, and can be sent again once the others are done.
func TestKeyQueue_DeliveryBudget(t *testing.T) {
	const one = 100 << 10 // holds one small delivery, not two
	for name, budget := range map[string]func() *keyqueue.Budget{
		"of the organization": func() *keyqueue.Budget { return keyqueue.NewBudget(one, 1<<30) },
		"of the replica":      func() *keyqueue.Budget { return keyqueue.NewBudget(1<<30, one) },
	} {
		t.Run(name, func(t *testing.T) {
			queues := v2routes.NewKeyQueues()
			queues.WaitingDeliveries = budget()
			f := newCaptureRoutesFixture(t, queues)
			for _, provider := range []string{"github", "azure-devops"} {
				ws := f.workspace(t, provider, provider, provider)
				release := f.holdCapture(t, ws)
				first := map[string]*http.Request{commitID(1): f.push(provider, provider, commitID(1))}
				wait := f.serveAll(t, first)
				eventually(t, "the first delivery waits", func() bool { return f.advisoryWaits(t) == 1 })
				late := map[string]func() *http.Request{
					commitID(2): func() *http.Request { return f.pullRequest(provider, provider, commitID(2), 2) },
					commitID(3): func() *http.Request { return f.push(provider, provider, commitID(3)) },
				}
				for commit, req := range late {
					wantRefusal(t, provider+" delivery", f.serve(req()), http.StatusServiceUnavailable)
					var event models.WebhookEvent
					if err := f.db.Take(&event, "\"commit\" = ? AND repository = ?", commit, "infra/"+provider).Error; err != nil {
						t.Fatal(err)
					}
					if event.Status != "failed" || event.ResponseCode != http.StatusServiceUnavailable || event.Message == "" || event.OrganizationID == nil || *event.OrganizationID != f.org.ID {
						t.Errorf("the refused delivery is recorded as %s %d %q, want failed, 503 and a reason in the organization", event.Status, event.ResponseCode, event.Message)
					}
				}
				// A delivery that matches no workspace waits for nothing, so it needs no room.
				if w := f.serve(f.push(provider, "unknown", commitID(9))); w.Code != http.StatusOK {
					t.Errorf("a delivery for no workspace answered %d: %s", w.Code, w.Body)
				}
				release()
				allAnswered(t, wait)
				if used := queues.WaitingDeliveries.Used(); used != 0 {
					t.Errorf("%d bytes are taken after the deliveries, want none", used)
				}
				for commit, req := range late {
					if w := f.serve(req()); w.Code != http.StatusOK {
						t.Errorf("sent again, a delivery answered %d: %s", w.Code, w.Body)
					}
					first[commit] = nil
				}
				f.wantRuns(t, ws, first)
			}
		})
	}
}
