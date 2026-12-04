// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
)

// gatedVerifier holds every credential lookup until gate closes, and records how many ran at once.
type gatedVerifier struct {
	gate          chan struct{}
	key           *models.APIKey // returned once the gate opens; nil means the token is unknown
	running, most atomic.Int64
}

func (v *gatedVerifier) VerifyAPIKey(string) (*models.APIKey, error) {
	n := v.running.Add(1)
	for {
		m := v.most.Load()
		if n <= m || v.most.CompareAndSwap(m, n) {
			break
		}
	}
	<-v.gate
	v.running.Add(-1)
	if v.key == nil {
		return nil, errors.New("invalid api key")
	}
	return v.key, nil
}
func (*gatedVerifier) UpdateLastUsed(uuid.UUID) error                  { return nil }
func (*gatedVerifier) IsTeamMember(uuid.UUID, uuid.UUID) (bool, error) { return false, nil }
func (*gatedVerifier) ActiveAPIKey(uuid.UUID) (*models.APIKey, error)  { return nil, errors.New("none") }

func capRouter(s *Service, handler gin.HandlerFunc) *gin.Engine {
	// The API initializes its logger at startup; do the same before requests run concurrently, since
	// the logger's lazy initialization on first use is not safe for concurrent callers.
	logger.Get()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(s.AuthenticateMiddleware())
	r.GET("/api/v2/runner/heartbeat", handler)
	r.GET("/api/v2/organizations", handler)
	return r
}

func bearer(r *gin.Engine, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, http.NoBody)
	req.Header.Set("Authorization", "Bearer tfe-unknown-token")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// burst sends n concurrent requests to path, opens the gate after hold, and returns the status codes.
func burst(r *gin.Engine, v *gatedVerifier, path string, n int, hold time.Duration) map[int]int {
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := bearer(r, path)
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		}()
	}
	time.Sleep(hold)
	close(v.gate)
	wg.Wait()
	return codes
}

func TestRunnerCredentialLookupsAreCapped(t *testing.T) {
	v := &gatedVerifier{gate: make(chan struct{})}
	s := &Service{apiKeyService: v}
	s.LimitRunnerLookups(2)
	codes := burst(capRouter(s, func(c *gin.Context) { c.Status(http.StatusOK) }), v, "/api/v2/runner/heartbeat", 10, RunnerLookupWait+500*time.Millisecond)
	if got := v.most.Load(); got != 2 {
		t.Errorf("%d runner credential lookups ran at once with a cap of 2", got)
	}
	if codes[http.StatusUnauthorized] != 2 || codes[http.StatusServiceUnavailable] != 8 {
		t.Errorf("answers %v, want 2 unknown-token 401s and 8 503s for the requests that found no free slot", codes)
	}
}

func TestRunnerLookupCapAnswersRetryAfter(t *testing.T) {
	v := &gatedVerifier{gate: make(chan struct{})}
	s := &Service{apiKeyService: v}
	s.LimitRunnerLookups(1)
	r := capRouter(s, func(c *gin.Context) { c.Status(http.StatusOK) })
	go bearer(r, "/api/v2/runner/heartbeat") // holds the only slot until the gate opens
	time.Sleep(50 * time.Millisecond)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- bearer(r, "/api/v2/runner/heartbeat") }()
	var w *httptest.ResponseRecorder
	select {
	case w = <-done:
	case <-time.After(RunnerLookupWait + time.Second):
	}
	close(v.gate)
	if w == nil {
		t.Fatal("a request with no free slot did not answer within the wait")
	}
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Errorf("a request with no free slot got %d with Retry-After %q, want 503 with Retry-After 1", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestOtherPathsAreNotCapped(t *testing.T) {
	v := &gatedVerifier{gate: make(chan struct{})}
	s := &Service{apiKeyService: v}
	s.LimitRunnerLookups(2)
	codes := burst(capRouter(s, func(c *gin.Context) { c.Status(http.StatusOK) }), v, "/api/v2/organizations", 10, 300*time.Millisecond)
	if got := v.most.Load(); got != 10 {
		t.Errorf("%d lookups ran at once outside /api/v2/runner/, want all 10", got)
	}
	if codes[http.StatusUnauthorized] != 10 {
		t.Errorf("answers %v, want 10 unknown-token 401s", codes)
	}
}

// A handler that holds its request, as a long-polled heartbeat does, keeps no lookup slot.
func TestRunnerLookupSlotIsReleasedBeforeTheHandler(t *testing.T) {
	userID, orgID := uuid.New(), uuid.New()
	key := &models.APIKey{ID: uuid.New(), UserID: &userID, Kind: models.APIKeyKindOrg, OrganizationID: &orgID}
	v := &gatedVerifier{gate: make(chan struct{}), key: key}
	close(v.gate)
	s := NewServiceWithLookups(&mockUserRepo{getByIDFn: func(uuid.UUID) (*models.User, error) {
		return &models.User{ID: userID, Email: "runner@example.com"}, nil
	}})
	s.SetAPIKeyService(v)
	s.LimitRunnerLookups(1)
	release := make(chan struct{})
	r := capRouter(s, func(c *gin.Context) { <-release; c.Status(http.StatusOK) })
	held := make(chan int, 1)
	go func() { held <- bearer(r, "/api/v2/runner/heartbeat").Code }()
	time.Sleep(100 * time.Millisecond)
	second := make(chan int, 1)
	go func() { second <- bearer(r, "/api/v2/runner/heartbeat").Code }()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if a, b := <-held, <-second; a != http.StatusOK || b != http.StatusOK {
		t.Errorf("two authenticated requests whose handlers overlap got %d and %d, want both 200 with a cap of 1", a, b)
	}
}
