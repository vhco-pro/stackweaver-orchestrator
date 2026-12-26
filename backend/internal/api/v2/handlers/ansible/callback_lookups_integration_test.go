// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The name lookups of a provisioning callback cost a stranger's request nothing: they follow the key,
// they end, and they never pile up (#1647).
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set.

//go:build integration

package ansible

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
)

// blockingResolver counts the lookups that reach it and holds each until its context ends.
type blockingResolver struct{ lookups atomic.Int32 }

func (r *blockingResolver) LookupAddr(ctx context.Context, _ string) ([]string, error) {
	r.lookups.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (r *blockingResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	r.lookups.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCallback_LookupsAreBoundedAndAfterTheKey(t *testing.T) {
	f := setupAnsibleSubResourceAuthz(t)
	if err := f.db.Model(&models.AnsibleJobTemplate{}).Where("id = ?", f.templateID).Updates(map[string]any{
		"allow_callbacks": true, "host_config_key": "callback-key", "inventory_id": f.inventoryID,
	}).Error; err != nil {
		t.Fatalf("enabling callbacks: %v", err)
	}
	t.Cleanup(func() { f.db.Where("template_id = ?", f.templateID).Delete(&models.AnsibleJob{}) })
	if err := f.db.Create(&models.AnsibleInventoryHost{InventoryID: uuid.MustParse(f.inventoryID), Name: "web1.example.test", Hostname: "web1.example.test", Enabled: true}).Error; err != nil {
		t.Fatal(err)
	}
	templates := repository.NewAnsibleJobTemplateRepository(f.db)
	jobs := ansiblesvc.NewJobService(repository.NewAnsibleJobRepository(f.db), repository.NewAnsiblePlaybookRepository(f.db),
		f.inventoryRepo, templates, repository.NewProjectRepository(f.db), nil)
	handler := func(resolver nameResolver) *ProvisioningCallbackHandler {
		h := NewProvisioningCallbackHandler(templates, jobs)
		h.names = newCallerNames(resolver)
		return h
	}
	call := func(ctx context.Context, h *ProvisioningCallbackHandler, address, key string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "id", Value: f.templateID}}
		c.Request = httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(`{"host_config_key":"`+key+`"}`))
		c.Request.RemoteAddr = address + ":4000"
		h.Handle(c) //nolint:contextcheck // the request carries ctx
		return rec
	}

	t.Run("a confirmed name finds the host", func(t *testing.T) {
		h := handler(&stubResolver{names: map[string][]string{"192.0.2.7": {"web1.example.test."}}, addresses: map[string][]string{"web1.example.test.": {"192.0.2.7"}}})
		if rec := call(t.Context(), h, "192.0.2.7", "callback-key"); rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"limit":"web1.example.test"`) {
			t.Fatalf("status = %d, want 201 for web1.example.test: %s", rec.Code, rec.Body)
		}
		var job models.AnsibleJob
		if err := f.db.First(&job, "template_id = ? AND callback_address = ?", f.templateID, "192.0.2.7").Error; err != nil || job.CallbackNames != "web1.example.test" {
			t.Errorf("the job stores the names %q, %v; want web1.example.test", job.CallbackNames, err)
		}
	})

	t.Run("a wrong key looks nothing up", func(t *testing.T) {
		resolver := &blockingResolver{}
		if rec := call(t.Context(), handler(resolver), "192.0.2.7", "not-the-key"); rec.Code != http.StatusForbidden || resolver.lookups.Load() != 0 {
			t.Errorf("status = %d after %d lookups, want 403 after none: %s", rec.Code, resolver.lookups.Load(), rec.Body)
		}
	})

	t.Run("lookups end within three seconds", func(t *testing.T) {
		start := time.Now()
		rec := call(t.Context(), handler(&blockingResolver{}), "192.0.2.8", "callback-key")
		if elapsed := time.Since(start); rec.Code != http.StatusBadRequest || elapsed < lookupDeadline || elapsed > lookupDeadline+2*time.Second {
			t.Errorf("status = %d after %s, want 400 just after %s: %s", rec.Code, elapsed, lookupDeadline, rec.Body)
		}
	})

	t.Run("a ninth request resolves nothing", func(t *testing.T) {
		resolver := &blockingResolver{}
		h := handler(resolver)
		ctx, release := context.WithCancel(t.Context())
		var blocked sync.WaitGroup
		for range 8 {
			blocked.Go(func() { h.names.confirmed(ctx, netip.MustParseAddr("192.0.2.8")) })
		}
		for deadline := time.Now().Add(2 * time.Second); resolver.lookups.Load() < 8 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		start := time.Now()
		rec := call(t.Context(), h, "10.0.0.1", "callback-key") // the fixture's host
		if elapsed := time.Since(start); rec.Code != http.StatusCreated || resolver.lookups.Load() != 8 || elapsed > 2*time.Second {
			t.Errorf("status = %d after %s and %d lookups, want 201 at once after 8: %s", rec.Code, elapsed, resolver.lookups.Load(), rec.Body)
		}
		release()
		blocked.Wait()
	})
}
