// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestRegistryPublishLimiter_ConcurrentAcquisition(t *testing.T) {
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", "")
	t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES_PER_ORGANIZATION", "")
	limiter := NewRegistryPublishLimiter()
	orgs := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	start := make(chan struct{})
	type place struct {
		org     uuid.UUID
		release func()
	}
	admitted := make(chan place, 96)
	var callers sync.WaitGroup
	for i := range cap(admitted) {
		org := orgs[i%len(orgs)]
		callers.Go(func() {
			<-start
			if release, ok := limiter.tryAcquire(org); ok {
				admitted <- place{org, release}
			}
		})
	}
	close(start)
	callers.Wait()
	close(admitted)
	byOrg := make(map[uuid.UUID]int)
	total := 0
	for p := range admitted {
		byOrg[p.org]++
		total++
		p.release()
		p.release()
	}
	if total != 4 {
		t.Errorf("admitted %d concurrent publishes, want 4", total)
	}
	for org, count := range byOrg {
		if count > 2 {
			t.Errorf("admitted %d concurrent publishes for organization %s, want at most 2", count, org)
		}
	}
	publish := func(org uuid.UUID) {
		t.Helper()
		release, ok := limiter.tryAcquire(org)
		if !ok {
			t.Fatalf("organization %s could not retake a released place", org)
		}
		t.Cleanup(release)
	}
	for i := range 4 {
		publish(orgs[i%2])
	}
	if release, ok := limiter.tryAcquire(orgs[2]); ok {
		release()
		t.Error("releasing twice opened a fifth place")
	}
}

func TestRegistryPublishLimiter_LeavesAPlaceForAnotherOrganization(t *testing.T) {
	for total := 1; total <= 8; total++ {
		for requested := 1; requested <= 8; requested++ {
			t.Run(fmt.Sprintf("%d_total_%d_per_organization", total, requested), func(t *testing.T) {
				t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES", strconv.Itoa(total))
				t.Setenv("STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES_PER_ORGANIZATION", strconv.Itoa(requested))
				limiter := NewRegistryPublishLimiter()
				first, second := uuid.New(), uuid.New()
				share := min(requested, max(1, total-1))
				for i := range share {
					release, ok := limiter.tryAcquire(first)
					if !ok {
						t.Fatalf("organization A was refused place %d of its share of %d", i+1, share)
					}
					t.Cleanup(release)
				}
				if release, ok := limiter.tryAcquire(first); ok {
					release()
					t.Error("organization A exceeded its share")
				}
				release, ok := limiter.tryAcquire(second)
				if ok {
					t.Cleanup(release)
				}
				if ok != (total > 1) {
					t.Errorf("organization B was admitted = %t with total %d", ok, total)
				}
			})
		}
	}
}

func TestRegistryPublishLimiter_BusyResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
	writeRegistryPublishBusy(c)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" || rec.Header().Get("Connection") != "close" {
		t.Errorf("busy response was %d with headers %v, want 503, Retry-After 5, and Connection close", rec.Code, rec.Header())
	}
}
