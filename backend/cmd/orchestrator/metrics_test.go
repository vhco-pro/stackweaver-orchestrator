// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
)

func TestOrchestratorErrorMetricsHaveInitialSamples(t *testing.T) {
	m := newOrchestratorMetrics(watchdog.New(0))
	scrape := metricstest.Scrape(t, m.handler)
	for _, operation := range orchestratorOperations {
		got, present := scrape.Value("stackweaver_orchestrator_errors_total", "operation", operation)
		if !present || got != 0 {
			t.Errorf("initial %s error count = %v (present %t), want 0", operation, got, present)
		}
	}
	for _, action := range []string{"queue_dispatch_released", "poolless_job_stamped"} {
		if got, present := scrape.Value("stackweaver_orchestrator_work_recovered_total", "action", action); !present || got != 0 {
			t.Errorf("initial recovered count of %s = %v (present %t), want 0", action, got, present)
		}
	}
	for _, name := range []string{"stackweaver_storage_requests_total", "stackweaver_http_requests_total"} {
		if _, present := scrape[name]; present {
			t.Errorf("the orchestrator serves %s, which it does not measure", name)
		}
	}
	if _, present := scrape.Value("stackweaver_vcs_requests_total", "provider", "github", "result", "ok"); !present {
		t.Error("the orchestrator does not serve its VCS requests")
	}
	if version, present := scrape.Value("stackweaver_schema_version"); !present || version < 1 {
		t.Errorf("stackweaver_schema_version = %v (present %t)", version, present)
	}
	if got, present := scrape.Value("stackweaver_orchestrator_info", "version", "unknown"); !present || got != 1 {
		t.Errorf("an unstamped build reports info %v (present %t), want version unknown", got, present)
	}
}

// Whoever the network lets reach the listener reads every label, so each has a fixed set of values.
func TestOrchestratorMetricsHaveOnlyTheirLabels(t *testing.T) {
	scrape := metricstest.Scrape(t, newOrchestratorMetrics(watchdog.New(0)).handler)
	table := metricstest.OrchestratorLabels(orchestratorLoops, orchestratorOperations)
	for _, problem := range table.Problems(scrape, nil, nil) {
		t.Error(problem)
	}
	for name := range table {
		if _, served := scrape[name]; !served {
			t.Errorf("the orchestrator does not serve %s from its start", name)
		}
	}
}

func TestOrchestratorMetricsReportTheState(t *testing.T) {
	watch := watchdog.New(0)
	m := newOrchestratorMetrics(watch)
	check := func(want string) {
		t.Helper()
		scrape := metricstest.Scrape(t, m.handler)
		for _, state := range []string{"starting", "running", "stopping", "stalled"} {
			expected := 0.0
			if state == want {
				expected = 1
			}
			if got, present := scrape.Value("stackweaver_orchestrator_state", "state", state); !present || got != expected {
				t.Errorf("state %s = %v (present %t) while %s", state, got, present, want)
			}
		}
	}
	check("starting")
	watch.Start()
	check("running")
	watch.Stop()
	check("stopping")
}

// The loops have their series from the first scrape, so the metrics name them. A loop that main
// starts and the list lacks would stall without a number.
func TestOrchestratorMetricsNameEveryLoop(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	started := map[string]bool{}
	for _, match := range regexp.MustCompile(`(?:startLoop\(|watchedPass\(watch, |watch\.Register\()"([^"]+)"`).FindAllSubmatch(source, -1) {
		started[string(match[1])] = true
	}
	if len(started) < 12 {
		t.Fatalf("found only %d loops in main.go", len(started))
	}
	for name := range started {
		if !slices.Contains(orchestratorLoops, name) {
			t.Errorf("loop %s has no metrics", name)
		}
	}
	for _, name := range orchestratorLoops {
		if !started[name] {
			t.Errorf("metrics name the loop %s, which main does not start", name)
		}
	}
	for _, match := range regexp.MustCompile(`recordError\("([^"]+)"\)`).FindAllSubmatch(source, -1) {
		if !slices.Contains(orchestratorOperations, string(match[1])) {
			t.Errorf("operation %s has no initial sample", match[1])
		}
	}
}

func TestOrchestratorMetricsSwitch(t *testing.T) {
	for value, on := range map[string]bool{"": false, "false": false, "true": true} {
		t.Setenv(orchestratorMetricsEnv, value)
		if m, err := configureOrchestratorMetrics(watchdog.New(0)); err != nil || (m != nil) != on {
			t.Errorf("%q: metrics %t, error %v; want metrics %t", value, m != nil, err, on)
		}
	}
	t.Setenv(orchestratorMetricsEnv, "yes")
	if _, err := configureOrchestratorMetrics(watchdog.New(0)); err == nil || !strings.Contains(err.Error(), orchestratorMetricsEnv) {
		t.Errorf("yes: error %v does not name the variable", err)
	}
}
