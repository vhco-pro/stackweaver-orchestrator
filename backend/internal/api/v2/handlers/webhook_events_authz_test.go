// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// An organization's webhook deliveries are read by those who manage its VCS settings. To anyone
// outside the organization it does not exist.
func TestWebhookEvents_ReadRequiresManageVCSSettings(t *testing.T) {
	f := setupPlatformAdminFixture(t)
	event := &models.WebhookEvent{OrganizationID: &f.orgA.ID, EventType: "push", Provider: "github", Repository: "acme/network-" + f.sfx, Status: "success", DeliveredAt: time.Now()}
	if err := f.db.Create(event).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", event.ID).Delete(&models.WebhookEvent{}) })

	h := NewWebhookEventHandlerV2(repository.NewWebhookEventRepository(f.db), repository.NewOrganizationRepository(f.db), f.authSvc, newProviderRBAC(f.db))
	r := platformAdminRouter()
	r.GET("/api/v2/organizations/:name/webhook-events", h.List)
	for _, tc := range []struct {
		name string
		as   identity
		want int
	}{
		{"an owner", browserAs(f.owner), http.StatusOK},
		{"a member without manage-vcs-settings", browserAs(f.member), http.StatusForbidden},
		{"a user outside the organization", browserAs(f.plain), http.StatusNotFound},
		{"an unauthenticated caller", identity{}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := platformAdminCall(t, r, http.MethodGet, "/api/v2/organizations/"+f.orgA.Name+"/webhook-events", tc.as, "")
			if rec.Code != tc.want {
				t.Errorf("status %d, want %d", rec.Code, tc.want)
			}
			if listed := strings.Contains(rec.Body.String(), event.Repository); listed != (tc.want == http.StatusOK) {
				t.Errorf("event listed = %v on status %d", listed, rec.Code)
			}
		})
	}
}
