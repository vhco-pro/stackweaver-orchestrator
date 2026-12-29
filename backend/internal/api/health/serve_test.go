// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
)

type orchestratorProbe struct {
	calls int
	err   error
}

func (p *orchestratorProbe) PingContext(context.Context) error {
	p.calls++
	return p.err
}

func TestOrchestratorProbes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		running   bool
		stop      bool
		stall     bool
		pingError error
		live      int
		ready     int
		pings     int
	}{
		{name: "starting", live: 200, ready: 503},
		{name: "running", running: true, live: 200, ready: 200, pings: 1},
		{name: "database down", running: true, pingError: errors.New("private connection detail"), live: 200, ready: 503, pings: 1},
		{name: "stopping", running: true, stop: true, stall: true, live: 200, ready: 503},
		{name: "stalled before watchdog tick", running: true, stall: true, live: 503, ready: 200, pings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := watchdog.New(time.Minute)
			if tc.stall {
				w.Register("cleanup", time.Minute).Start(time.Now().Add(-2 * time.Minute))
			}
			if tc.running {
				w.Start()
			}
			if tc.stop {
				w.Stop()
			}
			probe := &orchestratorProbe{err: tc.pingError}
			mux := OrchestratorHandler(w, NewReadiness(probe))
			for _, req := range []struct {
				path string
				want int
			}{
				{path: "/livez", want: tc.live},
				{path: "/readyz", want: tc.ready},
			} {
				res := httptest.NewRecorder()
				mux.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, req.path, nil))
				if res.Code != req.want {
					t.Errorf("%s = %d (%s), want %d", req.path, res.Code, res.Body, req.want)
				}
				if req.path == "/readyz" && tc.pingError != nil && res.Body.String() != string(unavailableBody) {
					t.Errorf("database failure body = %q, want %q", res.Body, unavailableBody)
				}
			}
			if probe.calls != tc.pings {
				t.Errorf("pings = %d, want %d", probe.calls, tc.pings)
			}
		})
	}
}

func TestProbeURLForPath(t *testing.T) {
	if got := ProbeURLForPath("[fe80::1%eth0]:9090", "/livez"); got != "http://[fe80::1%25eth0]:9090/livez" {
		t.Fatalf("probe URL = %q", got)
	}
}

func TestOrchestratorProbesAfterStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := watchdog.New(time.Minute)
		w.Register("cleanup", time.Minute).Start(time.Now().Add(-2 * time.Minute))
		w.Start()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exited := make(chan int, 1)
		go w.Run(ctx, func(string) {}, func(code int) { exited <- code })
		synctest.Wait()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if w.State() != watchdog.Stalled {
			t.Fatalf("watchdog state = %v, want stalled", w.State())
		}
		probe := &orchestratorProbe{}
		handler := OrchestratorHandler(w, NewReadiness(probe))
		for _, path := range []string{"/livez", "/readyz"} {
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
			if res.Code != http.StatusServiceUnavailable {
				t.Errorf("%s = %d, want 503", path, res.Code)
			}
		}
		if probe.calls != 0 {
			t.Errorf("stalled process made %d readiness pings", probe.calls)
		}
	})
}
