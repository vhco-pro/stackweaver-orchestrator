// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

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

// Firefox reads the answer to an upload only once it has sent the body. Closing the connection
// before that resets it, and the browser reports a network error instead of the refusal.
func TestRegistryPublishLimiter_BusyReachesAClientStillUploading(t *testing.T) {
	router := gin.New()
	router.POST("/", func(c *gin.Context) { writeRegistryPublishBusy(c) })
	server := httptest.NewServer(router)
	defer server.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const size = 32 << 20
	if _, err := fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: registry\r\nContent-Length: %d\r\n\r\n", size); err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for sent := 0; sent < size; sent += len(chunk) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("the upload was cut off after %d MiB: %v", sent>>20, err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("reading the refusal: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("answer = %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

// The refusal does not wait for the body, and a client that never sends it is not waited for.
func TestRegistryPublishLimiter_BusyAnswersBeforeTheBody(t *testing.T) {
	old := registryBusyDrain
	registryBusyDrain = 200 * time.Millisecond
	defer func() { registryBusyDrain = old }()
	router := gin.New()
	handled := make(chan struct{})
	router.POST("/", func(c *gin.Context) {
		defer close(handled)
		writeRegistryPublishBusy(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: registry\r\nContent-Length: 1000\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("answer = %d, want 503", resp.StatusCode)
	}
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Error("the handler still waits for a body that never comes")
	}
}
