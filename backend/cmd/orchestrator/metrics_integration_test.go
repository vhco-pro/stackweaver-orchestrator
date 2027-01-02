// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
)

func TestOrchestratorMetricsDuringStartup(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name, want := "disabled", http.StatusNotFound
		if enabled {
			name, want = "enabled", http.StatusOK
		}
		t.Run(name, func(t *testing.T) {
			vars := startTestEnv(t)
			if enabled {
				vars["ORCHESTRATOR_METRICS_ENABLED"] = "true"
			}
			addr, received := silentTLS(t)
			putAddress(t, vars, "REDIS", addr)
			vars["REDIS_TLS"] = "true"

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := mainCommand(ctx, isolatedEnv(vars))
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				_ = cmd.Wait()
			}()
			select {
			case <-received:
			case <-ctx.Done():
				t.Fatal("orchestrator did not reach Redis startup")
			}

			base := "http://" + vars["ORCHESTRATOR_HEALTH_HOST"] + ":" + vars["ORCHESTRATOR_HEALTH_PORT"]
			for _, probe := range []struct {
				path string
				want int
			}{{"/livez", http.StatusOK}, {"/readyz", http.StatusServiceUnavailable}, {"/metrics", want}} {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+probe.path, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != probe.want {
					t.Fatalf("%s returned %d, want %d", probe.path, resp.StatusCode, probe.want)
				}
				if probe.path == "/metrics" && enabled && !strings.Contains(string(body), "stackweaver_orchestrator_loop_last_progress_timestamp_seconds{loop=\"pending-runs\"} 0") {
					t.Error("startup scrape lacks the pending-runs progress gauge at zero")
				}
			}
		})
	}
}

func TestOrchestratorMetricsReportLoopProgress(t *testing.T) {
	watch := watchdog.New(time.Minute)
	metrics := newOrchestratorMetrics(watch)
	reporter := watch.Register("pending-runs", time.Second)
	reporter.Start(time.Unix(1000, 0))
	reporter.Report(time.Unix(1001, 0))
	checkOrchestratorMetrics(t, metrics,
		`stackweaver_orchestrator_loop_last_progress_timestamp_seconds{loop="pending-runs"} 1001`,
		`stackweaver_orchestrator_loop_active{loop="pending-runs"} 1`,
	)
	reporter.Finish(time.Unix(1002, 0))
	checkOrchestratorMetrics(t, metrics,
		`stackweaver_orchestrator_loop_last_progress_timestamp_seconds{loop="pending-runs"} 1002`,
		`stackweaver_orchestrator_loop_active{loop="pending-runs"} 0`,
	)
}

func checkOrchestratorMetrics(t *testing.T, metrics *orchestratorMetrics, want ...string) {
	t.Helper()
	response := httptest.NewRecorder()
	metrics.handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("scrape returned %d", response.Code)
	}
	for _, sample := range want {
		if !strings.Contains(response.Body.String(), sample+"\n") {
			t.Errorf("scrape lacks %s", sample)
		}
	}
}
