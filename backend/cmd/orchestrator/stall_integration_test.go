// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

var watchedStatements = map[string]string{
	"pending-runs":                 `THEN 0 ELSE 1 END, random()`,
	"cleanup":                      "runs.plan_expires_at <=",
	"pr-status":                    "configuration_versions.speculative =",
	"run-notifications":            "runs.status <> runs.notified_status",
	"change-request-notifications": "WHERE change_requests.notified_at IS NULL",
	"task-stages":                  "task_stages.stage =",
	"run-triggers":                 "completed_at IS NOT NULL AND run_triggers_fired_at IS NULL",
	"vcs-polling":                  "vcs_comparisons.status = ",
	"job-token-cleanup":            "DELETE FROM api_keys WHERE id IN",
	"start-sweeps":                 `UPDATE "runs" SET "dispatched_at"=`,
}

const testStallLimit = time.Minute

// realTimeOnly skips a test that waits out the orchestrator's real limits, one to five minutes a case.
// Together they took 28 of the 44 minutes of a complete integration run (2026-12-29), so
// `make test-orchestrator-limits` runs them, for a change to the watchdog, a loop or a request timeout.
func realTimeOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("ORCHESTRATOR_REAL_LIMITS") == "" {
		t.Skip("waits out a real limit: run `make test-orchestrator-limits`")
	}
}

// Each child opens its own application and readiness pools on the test PostgreSQL server.
var watchdogFixtureSlots = make(chan struct{}, 3)

type passLog struct {
	output  bytes.Buffer
	pending []byte
	passes  chan string
}

func (l *passLog) Write(p []byte) (int, error) {
	l.pending = append(l.pending, p...)
	for {
		line, rest, complete := bytes.Cut(l.pending, []byte("\n"))
		if !complete {
			break
		}
		l.pending = rest
		if name, ok := strings.CutPrefix(string(line), "test pass finished: "); ok {
			l.passes <- name
		}
	}
	return l.output.Write(p)
}

func watchdogFixture(t *testing.T, seed bool) string {
	t.Helper()
	watchdogFixtureSlots <- struct{}{}
	t.Cleanup(func() { <-watchdogFixtureSlots })
	db := schematest.Throwaway(t, "orchestrator_watchdog_", nil)
	if err := schema.Migrate(t.Context(), db, schema.Options{StateCrypto: childKeyring(t)}); err != nil {
		t.Fatalf("migrating watchdog fixture: %v", err)
	}
	if seed {
		org := models.Organization{ID: uuid.New(), Name: "watchdog"}
		project := models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "watchdog"}
		workspace := models.Workspace{ProjectID: project.ID, Name: "watchdog"}
		for _, row := range []any{&org, &project, &workspace} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("creating watchdog fixture: %v", err)
			}
		}
		now := time.Now()
		expired := now.Add(-time.Minute)
		dispatched := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPending, DispatchedAt: &now}
		applied := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusApplied, CompletedAt: &now}
		planned := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPlanned, PlanCompletedAt: &now, PlanExpiresAt: &expired}
		connection := models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitLab}
		version := models.ConfigurationVersion{WorkspaceID: workspace.ID, Speculative: true, CommitHash: "fixture", VCSRepository: "fixture/repo", VCSConnectionID: &connection.ID}
		request := models.ChangeRequest{WorkspaceID: workspace.ID, Subject: "Watchdog fixture", CreatedBy: uuid.New()}
		for _, row := range []any{&dispatched, &applied, &planned, &connection, &version, &request} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("creating watchdog work: %v", err)
			}
		}
		status := models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanOnly, Status: models.RunStatusPlannedAndFinished, ConfigurationVersionID: &version.ID}
		stage := models.TaskStage{RunID: dispatched.ID, Stage: models.TaskStagePrePlan}
		for _, row := range []any{&status, &stage} {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("creating watchdog run work: %v", err)
			}
		}
	}
	var name string
	if err := db.Raw("SELECT current_database()").Scan(&name).Error; err != nil {
		t.Fatalf("reading watchdog database name: %v", err)
	}
	return name
}

func startWatchdogChild(t *testing.T, database, mode string) (string, string, *passLog, <-chan error) {
	t.Helper()
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || dsn.User == nil || dsn.Hostname() == "" {
		t.Fatal("TEST_DATABASE_URL must name the test PostgreSQL database")
	}
	port := dsn.Port()
	if port == "" {
		port = "5432"
	}
	addr, control := startFaultProxy(t, mode, net.JoinHostPort(dsn.Hostname(), port))
	vars := startTestEnv(t)
	putAddress(t, vars, "DATABASE", addr)
	putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
	vars["DATABASE_USER"] = dsn.User.Username()
	vars["DATABASE_PASSWORD"], _ = dsn.User.Password()
	vars["DATABASE_NAME"] = database
	vars["DATABASE_SSLMODE"] = "disable"
	vars["ENCRYPTION_KEY"] = childEncryptionKey
	vars["AZURE_DEVOPS_CLIENT_ID"] = "watchdog-fixture"
	vars["AZURE_DEVOPS_CLIENT_SECRET"] = "watchdog-fixture"
	vars["STACKWEAVER_VCS_POLLING"] = "disabled"
	vars["ORCHESTRATOR_STALL_AFTER"] = testStallLimit.String()
	vars["ORCHESTRATOR_TEST_OBSERVE_PASSES"] = "1"

	ctx, cancel := context.WithCancel(t.Context())
	out := &passLog{passes: make(chan string, 1024)}
	cmd := mainCommand(ctx, isolatedEnv(vars))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("starting the orchestrator: %v", err)
	}
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		done <- cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
		if t.Failed() {
			t.Logf("orchestrator output:\n%s", out.output.String())
		}
	})
	return "http://127.0.0.1:" + vars["ORCHESTRATOR_HEALTH_PORT"], control, out, done
}

func waitForFaultMatch(t *testing.T, control string, done <-chan error) time.Time {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.NewTimer(75 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			t.Fatalf("orchestrator exited before the proxy matched: %v", err)
		case <-deadline.C:
			t.Fatal("proxy did not match the statement")
		case <-ticker.C:
			resp, err := client.Get(control)
			if err != nil {
				t.Fatalf("checking the proxy match: %v", err)
			}
			_ = resp.Body.Close()
			if resp.Header.Get("X-Faultproxy-Matched") == "true" {
				return time.Now()
			}
		}
	}
}

func expectWatchdogExit(t *testing.T, name string, matched time.Time, out *passLog, done <-chan error) {
	t.Helper()
	// Empty any reports buffered before the fault, then track completions through exit.
	for range len(out.passes) {
		<-out.passes
	}
	reported := make(map[string]bool)
	lastReport := make(map[string]time.Time)
	deadline := time.NewTimer(time.Until(matched.Add(testStallLimit + 30*time.Second)))
	defer deadline.Stop()
	for {
		select {
		case pass := <-out.passes:
			reported[pass] = true
			lastReport[pass] = time.Now()
		case err := <-done:
			elapsed := time.Since(matched)
			var exit *exec.ExitError
			line := fmt.Sprintf("orchestrator: loop %s made no progress for ", name)
			if !errors.As(err, &exit) || exit.ExitCode() != 3 || elapsed < testStallLimit-time.Second ||
				strings.Count(out.output.String(), line) != 1 {
				t.Fatalf("exit after %s = %v, want status 3 and one diagnostic for %s", elapsed, err, name)
			}
			if name != "start-sweeps" {
				for other := range watchedStatements {
					if other == name || other == "start-sweeps" || other == "job-token-cleanup" || other == "vcs-polling" {
						continue
					}
					// Cleanup's first tick may still be due when a loop that starts immediately exits.
					if other == "cleanup" && (name == "job-token-cleanup" || name == "vcs-polling" || name == "repository-identity") {
						continue
					}
					if !reported[other] || time.Since(lastReport[other]) > testStallLimit {
						t.Errorf("%s did not finish a pass while %s was stalled", other, name)
					}
				}
			}
			t.Logf("%s exited with status 3 after %s", name, elapsed)
			return
		case <-deadline.C:
			t.Fatalf("%s stalled but the orchestrator did not exit within 90s", name)
		}
	}
}

func TestOrchestratorWatchdogStalledStatement(t *testing.T) {
	t.Parallel()
	for name, sql := range watchedStatements {
		t.Run(name, func(t *testing.T) {
			if name != "run-triggers" { // one loop stands for the others in a normal run
				realTimeOnly(t)
			}
			t.Parallel()
			db := watchdogFixture(t, true)
			base, control, out, done := startWatchdogChild(t, db, "stall-statement "+sql)
			matched := waitForFaultMatch(t, control, done)
			waitForEndpoint(t, base+"/readyz", http.StatusOK)
			expectWatchdogExit(t, name, matched, out, done)
		})
	}
}

func TestOrchestratorWatchdogRepositoryIdentity(t *testing.T) {
	realTimeOnly(t)
	database := watchdogFixture(t, true)
	base, control, out, done := startWatchdogChild(t, database, "stall-statement identity_check_after NULLS FIRST")
	matched := waitForFaultMatch(t, control, done)
	waitForEndpoint(t, base+"/readyz", http.StatusOK)
	expectWatchdogExit(t, "repository-identity", matched, out, done)
}

func TestOrchestratorWatchdogIdle(t *testing.T) {
	realTimeOnly(t)
	t.Parallel()
	db := watchdogFixture(t, false)
	base, control, out, done := startWatchdogChild(t, db, "pass")
	waitForEndpoint(t, base+"/readyz", http.StatusOK)
	until := time.NewTimer(5 * time.Minute)
	defer until.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	client := &http.Client{Timeout: time.Second}
	for {
		select {
		case err := <-done:
			t.Fatalf("the idle orchestrator exited: %v", err)
		case <-ticker.C:
			resp, err := client.Get(base + "/livez")
			if err != nil {
				t.Fatalf("checking idle liveness: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("idle liveness = %d, want 200", resp.StatusCode)
			}
		case <-until.C:
			setFaultMode(t, control, "stall-statement "+watchedStatements["cleanup"])
			matched := waitForFaultMatch(t, control, done)
			expectWatchdogExit(t, "cleanup", matched, out, done)
			return
		}
	}
}
