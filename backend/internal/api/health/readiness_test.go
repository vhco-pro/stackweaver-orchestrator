// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package health

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"
)

// fakePinger stands in for the API's *sql.DB. Its behavior is chosen per test.
type fakePinger struct {
	mu       sync.Mutex
	err      error
	block    bool          // wait until the context ends, then return its error
	gate     chan struct{} // when set, wait until it is closed or the context ends
	gotCtx   context.Context
	received time.Time
	calls    int
}

func (f *fakePinger) PingContext(ctx context.Context) error {
	f.mu.Lock()
	f.gotCtx = ctx
	f.received = time.Now()
	f.calls++
	block, err, gate := f.block, f.err, f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

func (f *fakePinger) context() context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gotCtx
}

func (f *fakePinger) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newServer(t *testing.T, p Pinger) *httptest.Server {
	t.Helper()
	return newServerFor(t, NewReadiness(p))
}

func newServerFor(t *testing.T, r *Readiness) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/readyz", r)
	mux.Handle("/livez", Livez())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// answer is what a probe request returned; the body is already read and closed.
type answer struct {
	code   int
	header http.Header
	body   string
}

func do(t *testing.T, ctx context.Context, method, url string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, http.NoBody)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("sending %s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading body: %v", err)
	}
	return answer{code: resp.StatusCode, header: resp.Header, body: string(body)}
}

func assertHeaders(t *testing.T, resp answer) {
	t.Helper()
	if got := resp.header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := resp.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// assertSameHeaders checks that a HEAD answer carries every header of the
// GET answer with the same values, apart from Date (AC-01, AC-03).
func assertSameHeaders(t *testing.T, get, head answer) {
	t.Helper()
	for _, h := range []http.Header{get.header, head.header} {
		h.Del("Date")
	}
	if !reflect.DeepEqual(get.header, head.header) {
		t.Errorf("HEAD headers %v differ from GET headers %v", head.header, get.header)
	}
}

const (
	wantOK          = `{"status":"ok"}`
	wantUnavailable = `{"status":"unavailable","failing":["postgres"]}`
)

func TestReadyzAnswers(t *testing.T) {
	cases := []struct {
		name     string
		pinger   *fakePinger
		wantCode int
		wantBody string
	}{
		{"passing ping", &fakePinger{}, http.StatusOK, wantOK},
		{"failing ping", &fakePinger{err: errors.New("dial tcp 10.0.0.1:5432: connection refused")}, http.StatusServiceUnavailable, wantUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.pinger)
			resp := do(t, context.Background(), http.MethodGet, srv.URL+"/readyz")
			if resp.code != tc.wantCode {
				t.Errorf("GET status = %d, want %d", resp.code, tc.wantCode)
			}
			if resp.body != tc.wantBody {
				t.Errorf("GET body = %q, want %q", resp.body, tc.wantBody)
			}
			assertHeaders(t, resp)
			get := resp

			resp = do(t, context.Background(), http.MethodHead, srv.URL+"/readyz")
			if resp.code != tc.wantCode {
				t.Errorf("HEAD status = %d, want %d", resp.code, tc.wantCode)
			}
			if resp.body != "" {
				t.Errorf("HEAD body = %q, want empty", resp.body)
			}
			assertHeaders(t, resp)
			assertSameHeaders(t, get, resp)
		})
	}
}

func TestReadyzTimesOutAtTwoSeconds(t *testing.T) {
	p := &fakePinger{block: true}
	srv := newServer(t, p)
	start := time.Now()
	resp := do(t, context.Background(), http.MethodGet, srv.URL+"/readyz")
	elapsed := time.Since(start)
	if resp.code != http.StatusServiceUnavailable || resp.body != wantUnavailable {
		t.Fatalf("got %d %q, want 503 %q", resp.code, resp.body, wantUnavailable)
	}
	if elapsed > 2500*time.Millisecond {
		t.Errorf("answered after %v, want within 2.5s", elapsed)
	}
	// The deadline is set when the check starts, just before it calls the pinger, so it is measured
	// from the fake's entry time, not from the client's send: middleware and transport time stay out.
	ctx := p.context()
	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("the ping context has no deadline")
	}
	p.mu.Lock()
	entered := p.received
	p.mu.Unlock()
	if d := deadline.Sub(entered); d < 1900*time.Millisecond || d > 2*time.Second {
		t.Errorf("deadline %v after the check called the pinger, want between 1.9s and 2s", d)
	}
}

func TestReadyzLeavingDoesNotCancelTheCheck(t *testing.T) {
	p := &fakePinger{gate: make(chan struct{})}
	srv := newServer(t, p)
	// Callers that arrive and leave at once, one after another.
	for range 5 {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/readyz", http.NoBody)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
		waitFor(t, "the check", func() bool { return p.context() != nil })
		time.Sleep(20 * time.Millisecond)
		cancel()
		<-done
	}
	if err := p.context().Err(); err != nil {
		t.Fatalf("the check ended with %v after its callers left", err)
	}
	if got := p.callCount(); got != 1 {
		t.Fatalf("callers that left started %d checks, want 1", got)
	}
	staying := make(chan answer, 1)
	go func() { staying <- do(t, context.Background(), http.MethodGet, srv.URL+"/readyz") }()
	time.Sleep(50 * time.Millisecond)
	close(p.gate)
	if resp := <-staying; resp.code != http.StatusOK {
		t.Errorf("a caller joining the running check got %d, want 200", resp.code)
	}
	if got := p.callCount(); got != 1 {
		t.Errorf("%d checks, want 1", got)
	}
}

func TestLivez(t *testing.T) {
	srv := newServer(t, &fakePinger{err: errors.New("postgres is down")})
	resp := do(t, context.Background(), http.MethodGet, srv.URL+"/livez")
	if resp.code != http.StatusOK || resp.body != wantOK {
		t.Errorf("GET got %d %q, want 200 %q", resp.code, resp.body, wantOK)
	}
	assertHeaders(t, resp)
	get := resp
	resp = do(t, context.Background(), http.MethodHead, srv.URL+"/livez")
	if resp.code != http.StatusOK || resp.body != "" {
		t.Errorf("HEAD got %d %q, want 200 and no body", resp.code, resp.body)
	}
	assertHeaders(t, resp)
	assertSameHeaders(t, get, resp)
}

// waitFor polls cond until it holds or a second has passed.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestReadyzConcurrentRequestsShareOneCheck(t *testing.T) {
	p := &fakePinger{gate: make(chan struct{})}
	srv := newServer(t, p)
	const callers = 20
	codes := make(chan int, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- do(t, context.Background(), http.MethodGet, srv.URL+"/readyz").code
		}()
	}
	waitFor(t, "the first check", func() bool { return p.callCount() >= 1 })
	time.Sleep(100 * time.Millisecond) // give the other requests time to arrive
	if got := p.callCount(); got != 1 {
		t.Fatalf("%d checks in flight for %d concurrent requests, want 1", got, callers)
	}
	close(p.gate)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusOK {
			t.Errorf("a request sharing the check answered %d, want 200", code)
		}
	}
	if got := p.callCount(); got != 1 {
		t.Errorf("%d checks for one burst of requests, want 1", got)
	}
}

func TestReadyzReusesAResultForItsLifetime(t *testing.T) {
	p := &fakePinger{}
	r := NewReadiness(p)
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	srv := newServerFor(t, r)
	get := func() answer { return do(t, context.Background(), http.MethodGet, srv.URL+"/readyz") }

	if resp := get(); resp.code != http.StatusOK || p.callCount() != 1 {
		t.Fatalf("first request: %d after %d checks, want 200 after 1", resp.code, p.callCount())
	}
	p.mu.Lock()
	p.err = errors.New("connection refused")
	p.mu.Unlock()
	advance(ReadinessResultLifetime - time.Millisecond)
	if resp := get(); resp.code != http.StatusOK || resp.body != wantOK || p.callCount() != 1 {
		t.Errorf("within the lifetime: %d %q after %d checks, want the reused 200 after 1", resp.code, resp.body, p.callCount())
	}
	advance(time.Millisecond)
	resp := get()
	if resp.code != http.StatusServiceUnavailable || resp.body != wantUnavailable || p.callCount() != 2 {
		t.Errorf("after the lifetime: %d %q after %d checks, want 503 after 2", resp.code, resp.body, p.callCount())
	}
	assertHeaders(t, resp)
	if head := do(t, context.Background(), http.MethodHead, srv.URL+"/readyz"); head.code != http.StatusServiceUnavailable || head.body != "" || p.callCount() != 2 {
		t.Errorf("HEAD on the reused failure: %d %q after %d checks, want 503, no body, 2 checks", head.code, head.body, p.callCount())
	}
}

func TestReadyzRecoversAfterAFailedPing(t *testing.T) {
	p := &fakePinger{err: errors.New("connection refused")}
	r := NewReadiness(p)
	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	srv := newServerFor(t, r)

	resp := do(t, context.Background(), http.MethodGet, srv.URL+"/readyz")
	if resp.code != http.StatusServiceUnavailable || resp.body != wantUnavailable || p.callCount() != 1 {
		t.Fatalf("with a failing ping: %d %q after %d pings, want 503 %q after 1", resp.code, resp.body, p.callCount(), wantUnavailable)
	}
	p.mu.Lock()
	p.err = nil
	p.mu.Unlock()
	mu.Lock()
	now = now.Add(ReadinessResultLifetime)
	mu.Unlock()
	resp = do(t, context.Background(), http.MethodGet, srv.URL+"/readyz")
	if resp.code != http.StatusOK || resp.body != wantOK || p.callCount() != 2 {
		t.Errorf("once the ping succeeds again: %d %q after %d pings, want 200 %q after 2", resp.code, resp.body, p.callCount(), wantOK)
	}
}

func TestReadyzOneCallerLeavingKeepsTheSharedCheck(t *testing.T) {
	p := &fakePinger{gate: make(chan struct{})}
	srv := newServer(t, p)
	leaving, leave := context.WithCancel(context.Background())
	left := make(chan struct{})
	go func() {
		defer close(left)
		req, _ := http.NewRequestWithContext(leaving, http.MethodGet, srv.URL+"/readyz", http.NoBody)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	waitFor(t, "the shared check", func() bool { return p.context() != nil })
	staying := make(chan answer, 1)
	go func() { staying <- do(t, context.Background(), http.MethodGet, srv.URL+"/readyz") }()
	time.Sleep(100 * time.Millisecond) // let the second request join
	leave()
	<-left
	time.Sleep(50 * time.Millisecond)
	if err := p.context().Err(); err != nil {
		t.Fatalf("the shared check ended with %v when one of two callers left", err)
	}
	close(p.gate)
	if resp := <-staying; resp.code != http.StatusOK {
		t.Errorf("the remaining caller got %d, want 200", resp.code)
	}
	if got := p.callCount(); got != 1 {
		t.Errorf("%d checks, want 1", got)
	}
}

// TestReadyzNamesARequiredDependency: a dependency added with Requiring fails readiness under its own
// name, and a database that does not answer is still reported as postgres.
func TestReadyzNamesARequiredDependency(t *testing.T) {
	for _, tc := range []struct {
		name  string
		db    error
		ready bool
		code  int
		body  string
	}{
		{"both", nil, true, http.StatusOK, `{"status":"ok"}`},
		{"dependency missing", nil, false, http.StatusServiceUnavailable, `{"status":"unavailable","failing":["storage"]}`},
		{"database down", errors.New("down"), false, http.StatusServiceUnavailable, `{"status":"unavailable","failing":["postgres"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewReadiness(Requiring(&fakePinger{err: tc.db}, "storage", func() bool { return tc.ready }))
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
			if w.Code != tc.code || w.Body.String() != tc.body {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tc.code, tc.body)
			}
		})
	}
}
