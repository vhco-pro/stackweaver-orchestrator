// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/lanes"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	githubReceiverEnv = "ORCHESTRATOR_TEST_GITHUB_RECEIVER"
	azureReceiverEnv  = "ORCHESTRATOR_TEST_AZURE_RECEIVER"
)

type providerReceiverTransport struct {
	endpoint *url.URL
	base     http.RoundTripper
	hosts    []string
}

func (tr providerReceiverTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !slices.Contains(tr.hosts, req.URL.Host) {
		return nil, fmt.Errorf("unexpected test provider host %q", req.URL.Host)
	}
	local := req.Clone(req.Context())
	local.URL.Scheme, local.URL.Host = tr.endpoint.Scheme, tr.endpoint.Host
	return tr.base.RoundTrip(local)
}

func useProviderReceiver(t *testing.T, address string, hosts ...string) {
	t.Helper()
	endpoint, err := url.Parse(address)
	require.NoError(t, err)
	saved := http.DefaultTransport
	http.DefaultTransport = providerReceiverTransport{endpoint: endpoint, base: saved, hosts: hosts}
	t.Cleanup(func() { http.DefaultTransport = saved })
}

func TestRunMainWithGitHubReceiver(t *testing.T) {
	address := os.Getenv(githubReceiverEnv)
	if address == "" {
		t.Skip("runs main for the GitHub timeout test")
	}
	useProviderReceiver(t, address, "api.github.com")
	TestRunMain(t)
}

func answerGitHubStatusRequest(w http.ResponseWriter, path string) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(path, "/access_tokens"):
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"test-installation","expires_at":"2099-01-01T00:00:00Z"}`)
	case strings.HasPrefix(path, "/app/installations/"):
		_, _ = io.WriteString(w, `{"id":1,"account":{"id":42,"login":"infra","type":"Organization"}}`)
	case strings.Contains(path, "/statuses/"):
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":1}`)
	default:
		_, _ = io.WriteString(w, `{"id":123,"full_name":"infra/repo"}`)
	}
}

func TestOrchestratorGitHubProviderTimeout(t *testing.T) {
	realTimeOnly(t)
	for name, stallPath := range map[string]string{
		"token":      "/app/installations/1/access_tokens",
		"status":     "/repos/infra/repo/statuses/first",
		"repository": "/repos/infra/repo",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := schematest.Throwaway(t, "orchestrator_github_", nil)
			require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: childKeyring(t)}))
			fixture := &deliveryFixture{db: db}
			who := fixture.tenant(t, "github-timeout")
			identityCheckAfter := time.Now().Add(time.Hour)
			seed := func(installation, commit string) *models.Run {
				workspace := who.workspace
				conn := &models.VCSConnection{
					OrganizationID: who.org.ID, Provider: models.VCSProviderGitHub,
					InstallationID: installation, IdentityCheckAfter: &identityCheckAfter,
				}
				if name == "repository" && commit == "first" {
					accountID, repoID := "42", "123"
					conn.AccountID, conn.AccountName, conn.AccountType = &accountID, "infra", "organization"
					fixture.create(t, conn)
					workspace = &models.Workspace{
						ProjectID: who.workspace.ProjectID, Name: "recorded-repository",
						VCSConnectionID: &conn.ID, VCSRepository: "infra/repo", VCSRepositoryID: &repoID,
					}
					fixture.create(t, workspace)
				} else {
					fixture.create(t, conn)
				}
				version := &models.ConfigurationVersion{
					WorkspaceID: workspace.ID, Speculative: true, CommitHash: commit,
					VCSRepository: "infra/repo", VCSConnectionID: &conn.ID,
				}
				if workspace.VCSRepositoryID != nil {
					version.VCSLinkGeneration = &workspace.VCSLinkGeneration
				}
				fixture.create(t, version)
				run := &models.Run{
					WorkspaceID: workspace.ID, ConfigurationVersionID: &version.ID,
					Status: models.RunStatusPlannedAndFinished, Operation: models.RunOperationPlanOnly,
					// Keep the notification loop from reordering the status queue.
					NotifiedStatus: models.RunStatusPlannedAndFinished,
				}
				fixture.create(t, run)
				return run
			}
			// The poll processes the most recently updated run first.
			second := seed("2", "second")
			first := seed("1", "first")
			require.NoError(t, db.Model(second).UpdateColumn("updated_at", first.UpdatedAt.Add(-time.Minute)).Error)

			receiver, arrived, ended := silentProviderReceiver(t, stallPath, answerGitHubStatusRequest)
			vars := statusTimeoutEnv(t, db)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			vars["GITHUB_APP_ID"], vars["GITHUB_APP_NAME"] = "1", "github-timeout"
			vars["GITHUB_APP_PRIVATE_KEY"] = string(pem.EncodeToMemory(&pem.Block{
				Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
			}))
			vars[githubReceiverEnv] = receiver

			output := proveStatusTimeout(t, db, vars, "TestRunMainWithGitHubReceiver", "GitHub "+name, arrived, ended, second.ID)
			if name == "repository" {
				require.Contains(t, output, "checking the repository for run "+first.ID)
			} else {
				require.Contains(t, output, "Failed to update GitHub status check for run "+first.ID)
			}
			if name == "repository" {
				require.Contains(t, output, "GitHub did not answer in time")
			} else {
				require.Contains(t, output, "Client.Timeout exceeded")
			}
		})
	}
}

func TestOrchestratorGitHubStatusReportsBetweenRequests(t *testing.T) {
	var reports atomic.Int32
	atPost := make(chan int32, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/repos/infra/repo/statuses/commit" {
			atPost <- reports.Load()
		}
		answerGitHubStatusRequest(w, req.URL.Path)
	}))
	t.Cleanup(receiver.Close)
	useProviderReceiver(t, receiver.URL, "api.github.com")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	status := vcs.NewGitHubStatusService(vcs.NewGitHubAppService("1", key))
	ctx := progress.WithReporter(t.Context(), func() { reports.Add(1) })
	require.NoError(t, status.UpdateStatusCheck(ctx, "1", "infra", "repo", "commit", "test", vcs.StatusStatePending, "", ""))
	select {
	case count := <-atPost:
		require.Positive(t, count, "the token request ended without reporting progress before the status post")
		require.Greater(t, reports.Load(), count, "the status post ended without reporting progress")
	default:
		t.Fatal("the status post did not reach the receiver")
	}
}

func TestOrchestratorGitHubIdentityReportsBetweenRequests(t *testing.T) {
	var reports atomic.Int32
	type observation struct {
		path    string
		reports int32
	}
	seen := make(chan observation, 3)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen <- observation{req.URL.Path, reports.Load()}
		answerGitHubStatusRequest(w, req.URL.Path)
	}))
	t.Cleanup(receiver.Close)
	registry := repositoryIdentityTestProviders(t, receiver.URL)
	accountID := "42"
	conn := &models.VCSConnection{
		Provider: models.VCSProviderGitHub, InstallationID: "1",
		AccountID: &accountID, AccountName: "infra", AccountType: "organization",
	}
	provider, err := registry.GetProvider(conn)
	require.NoError(t, err)
	ctx := progress.WithReporter(t.Context(), func() { reports.Add(1) })
	name, err := vcs.ResolveRepositoryIdentity(ctx, provider, conn, "123", "infra/repo")
	require.NoError(t, err)
	require.Equal(t, "infra/repo", name)
	var previous int32 = -1
	for _, path := range []string{"/app/installations/1", "/app/installations/1/access_tokens", "/repos/infra/repo"} {
		select {
		case got := <-seen:
			require.Equal(t, path, got.path)
			require.Greater(t, got.reports, previous, "no progress reported before %s", path)
			previous = got.reports
		default:
			t.Fatalf("no request for %s", path)
		}
	}
	require.Greater(t, reports.Load(), previous, "no progress reported after the repository lookup")
}

func TestOrchestratorGitHubPersonalIdentityTimeout(t *testing.T) {
	realTimeOnly(t)
	receiver, arrived, ended := silentProviderReceiver(t, "/repos/infra/repo", answerGitHubStatusRequest)
	registry := repositoryIdentityTestProviders(t, receiver)
	conn := &models.VCSConnection{
		Provider: models.VCSProviderGitHub, AccountName: "infra", AccessToken: "fixture",
	}
	provider, err := registry.GetProvider(conn)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	_, err = vcs.ResolveRepositoryIdentity(ctx, provider, conn, "123", "infra/repo")
	require.ErrorContains(t, err, "GitHub did not answer in time")
	require.NoError(t, ctx.Err(), "personal-token request exceeded the client deadline")
	receiveBefore(t, arrived, time.Second, "the personal-token repository request")
	elapsed := receiveBefore(t, ended, time.Second, "the personal-token request cancellation")
	require.GreaterOrEqual(t, elapsed, 29*time.Second)
	require.Less(t, elapsed, 35*time.Second)
}

func statusTimeoutEnv(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	vars := startTestEnv(t)
	vars["DATABASE_HOST"], vars["DATABASE_PORT"] = dsn.Hostname(), dsn.Port()
	vars["DATABASE_USER"] = dsn.User.Username()
	vars["DATABASE_PASSWORD"], _ = dsn.User.Password()
	vars["DATABASE_SSLMODE"] = "disable"
	var database string
	require.NoError(t, db.Raw("SELECT current_database()").Scan(&database).Error)
	vars["DATABASE_NAME"] = database
	putAddress(t, vars, "REDIS", miniredis.RunT(t).Addr())
	vars["ENCRYPTION_KEY"] = childEncryptionKey
	vars["STACKWEAVER_VCS_POLLING"] = "disabled"
	vars["ORCHESTRATOR_STALL_AFTER"] = testStallLimit.String()
	return vars
}

func proveStatusTimeout(t *testing.T, db *gorm.DB, vars map[string]string, entry, request string, arrived <-chan time.Time, ended <-chan time.Duration, secondID string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := mainCommand(ctx, isolatedEnv(vars))
	cmd.Args[1] = "-test.run=^" + entry + "$"
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("starting the orchestrator: %v", err)
	}
	var exitErr error
	done := make(chan struct{})
	go func() {
		exitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("orchestrator output:\n%s", output.String())
		}
	})

	var started time.Time
	select {
	case started = <-arrived:
	case <-done:
		t.Fatalf("orchestrator exited before the %s request arrived: %v", request, exitErr)
	case <-time.After(45 * time.Second):
		t.Fatalf("%s request did not reach the receiver", request)
	}
	var queued models.Run
	require.NoError(t, db.First(&queued, "id = ?", secondID).Error)
	require.Empty(t, queued.LastCommitStatusState, "the next run was processed before the first request timed out")
	select {
	case elapsed := <-ended:
		require.GreaterOrEqual(t, elapsed, 29*time.Second)
		require.LessOrEqual(t, elapsed, 35*time.Second)
		t.Logf("%s request ended after %s", request, elapsed.Round(time.Millisecond))
	case <-time.After(time.Until(started.Add(35 * time.Second))):
		t.Fatalf("%s request was still waiting after 35s", request)
	}

	eventually(t, "the next run's status to be recorded", func() bool {
		var posted models.Run
		require.NoError(t, db.First(&posted, "id = ?", secondID).Error)
		return posted.LastCommitStatusState == string(vcs.StatusStateSuccess)
	})
	select {
	case <-done:
		t.Fatalf("orchestrator exited after the provider timeout: %v", exitErr)
	case <-time.After(time.Until(started.Add(2 * time.Minute))):
	}
	waitForEndpoint(t, "http://127.0.0.1:"+vars["ORCHESTRATOR_HEALTH_PORT"]+"/livez", http.StatusOK)
	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-done:
		require.NoError(t, exitErr)
	case <-time.After(10 * time.Second):
		t.Fatal("orchestrator did not stop after SIGTERM")
	}
	return output.String()
}

func TestRunMainWithAzureReceiver(t *testing.T) {
	address := os.Getenv(azureReceiverEnv)
	if address == "" {
		t.Skip("runs main for the Azure DevOps timeout test")
	}
	useProviderReceiver(t, address, "dev.azure.com", "login.microsoftonline.com")
	TestRunMain(t)
}

func TestOrchestratorAzureDevOpsProviderTimeout(t *testing.T) {
	realTimeOnly(t)
	for _, stall := range []string{"refresh", "status"} {
		t.Run(stall, func(t *testing.T) {
			t.Parallel()
			db := schematest.Throwaway(t, "orchestrator_azure_", nil)
			require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: childKeyring(t)}))
			fixture := &deliveryFixture{db: db}
			who := fixture.tenant(t, "azure-timeout")
			now := time.Now()
			checkAfter := now.Add(time.Hour)
			refreshDue := now.Add(4 * time.Minute)
			seed := func(pr int, expiresAt *time.Time) *models.Run {
				conn := &models.VCSConnection{
					OrganizationID: who.org.ID, Provider: models.VCSProviderAzureDevOps,
					AccountName: fmt.Sprintf("infra-%d", pr), IdentityCheckAfter: &checkAfter, TokenExpiresAt: expiresAt,
					AccessToken: "test-access", RefreshToken: "test-refresh",
				}
				fixture.create(t, conn)
				version := &models.ConfigurationVersion{
					WorkspaceID: who.workspace.ID, Speculative: true, CommitHash: fmt.Sprint(pr), PRNumber: pr,
					VCSRepository: "project/repo", VCSConnectionID: &conn.ID,
				}
				fixture.create(t, version)
				run := &models.Run{
					WorkspaceID: who.workspace.ID, ConfigurationVersionID: &version.ID,
					Status: models.RunStatusPlannedAndFinished, Operation: models.RunOperationPlanOnly,
					// Keep the notification loop from reordering the status queue.
					NotifiedStatus: models.RunStatusPlannedAndFinished,
				}
				fixture.create(t, run)
				return run
			}
			second := seed(2, &checkAfter)
			first := seed(1, &refreshDue)
			require.NoError(t, db.Model(second).UpdateColumn("updated_at", first.UpdatedAt.Add(-time.Minute)).Error)

			stallPath := "/infra-1/project/_apis/git/repositories/repo/pullRequests/1/statuses"
			if stall == "refresh" {
				stallPath = "/common/oauth2/v2.0/token"
			}
			receiver, arrived, ended := silentProviderReceiver(t, stallPath, answerAzureRequest)
			vars := statusTimeoutEnv(t, db)
			vars[azureReceiverEnv] = receiver
			vars["AZURE_DEVOPS_CLIENT_ID"], vars["AZURE_DEVOPS_CLIENT_SECRET"] = "test-client", "test-secret"
			output := proveStatusTimeout(t, db, vars, "TestRunMainWithAzureReceiver", "Azure DevOps "+stall, arrived, ended, second.ID)
			if stall == "refresh" {
				require.Contains(t, output, "Azure DevOps token refresh failed")
			} else {
				require.Contains(t, output, "Failed to update ADO PR status for run "+first.ID)
			}
			require.Contains(t, output, "Client.Timeout exceeded")
		})
	}
}

func answerAzureRequest(w http.ResponseWriter, path string) {
	w.Header().Set("Content-Type", "application/json")
	if path == "/common/oauth2/v2.0/token" {
		_, _ = io.WriteString(w, `{"access_token":"refreshed","expires_in":3600}`)
		return
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, `{"id":1}`)
}

func silentProviderReceiver(t *testing.T, stallPath string, answer func(http.ResponseWriter, string)) (string, <-chan time.Time, <-chan time.Duration) {
	t.Helper()
	arrived := make(chan time.Time, 1)
	ended := make(chan time.Duration, 1)
	release := make(chan struct{})
	var firstRequest atomic.Bool
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != stallPath {
			answer(w, req.URL.Path)
			return
		}
		started := time.Now()
		_, _ = io.Copy(io.Discard, req.Body)
		first := firstRequest.CompareAndSwap(false, true)
		if first {
			arrived <- started
		}
		select {
		case <-req.Context().Done():
			if first {
				ended <- time.Since(started)
			}
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		receiver.Close()
	})
	return receiver.URL, arrived, ended
}

func TestOrchestratorAzureDevOpsStatusReportsBetweenRequests(t *testing.T) {
	var reports atomic.Int32
	atPost := make(chan int32, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/statuses") {
			atPost <- reports.Load()
		}
		answerAzureRequest(w, req.URL.Path)
	}))
	t.Cleanup(receiver.Close)
	t.Setenv("AZURE_DEVOPS_CLIENT_ID", "test-client")
	t.Setenv("AZURE_DEVOPS_CLIENT_SECRET", "test-secret")
	t.Setenv("AZURE_DEVOPS_TENANT_ID", "common")
	endpoint, err := url.Parse(receiver.URL)
	require.NoError(t, err)
	manager, err := vcs.NewAzureDevOpsManagerWithHTTPClient(http.Client{Transport: providerReceiverTransport{
		endpoint: endpoint, base: http.DefaultTransport, hosts: []string{"dev.azure.com", "login.microsoftonline.com"},
	}})
	require.NoError(t, err)
	status := vcs.NewAzureDevOpsStatusService(manager, nil)
	var atPersist int32
	registry := vcs.NewProviderRegistry(nil, manager, func(context.Context, *models.VCSConnection) error {
		atPersist = reports.Load()
		return nil
	}, nil)
	expired := time.Now().Add(-time.Hour)
	conn := &models.VCSConnection{Provider: models.VCSProviderAzureDevOps, AccountName: "infra", RefreshToken: "old", TokenExpiresAt: &expired}
	ctx := progress.WithReporter(t.Context(), func() { reports.Add(1) })
	require.True(t, updateADOStatusCheck(ctx, &models.Run{}, conn, &models.ConfigurationVersion{PRNumber: 1},
		"project", "repo", "test", vcs.StatusStatePending, "", "", status, registry))
	select {
	case count := <-atPost:
		require.Positive(t, atPersist, "the token refresh ended without reporting progress before storing the token")
		require.Greater(t, count, atPersist, "storing the token ended without reporting progress before the status post")
		require.Greater(t, reports.Load(), count, "the status post ended without reporting progress")
	default:
		t.Fatal("the status post did not reach the receiver")
	}
}

func TestOrchestratorWebhookTimeouts(t *testing.T) {
	realTimeOnly(t)
	// Initialize the logger before both delivery loops can log concurrently.
	logger.Get()
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_RUN_TASKS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_PROTECTED_PLAN_DELIVERY", "")
	terraformHandlers.SetTaskTokenSecret([]byte("0123456789abcdef0123456789abcdef"))
	t.Cleanup(func() { terraformHandlers.SetTaskTokenSecret(nil) })

	for _, name := range []string{"notification", "run-task"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fixture := newDeliveryFixture(t)
			who := fixture.tenant(t, name)
			var delivered atomic.Int32
			receiver, arrived, ended := silentProviderReceiver(t, "/silent", func(w http.ResponseWriter, path string) {
				if path == "/next" {
					delivered.Add(1)
				}
				w.WriteHeader(http.StatusNoContent)
			})

			var pass func(context.Context)
			var failedResultID string
			switch name {
			case "notification":
				for _, cfg := range []models.NotificationConfiguration{
					{WorkspaceID: &who.workspace.ID, URL: receiver + "/silent"},
					{ProjectID: &who.workspace.ProjectID, URL: receiver + "/next"},
				} {
					cfg.Name, cfg.Destination, cfg.Enabled = name, models.NotificationDestinationGeneric, true
					cfg.Triggers = models.StringArray{models.NotificationTriggerCompleted}
					fixture.create(t, &cfg)
				}
				notifier := notification.NewService(repository.NewNotificationConfigurationRepository(fixture.db), nil, "")
				pass = func(ctx context.Context) {
					notifier.NotifyRun(ctx, notification.RunContext{
						WorkspaceID: who.workspace.ID, ProjectID: who.workspace.ProjectID,
						Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply,
					})
				}
			case "run-task":
				run, stage := fixture.stage(t, who, models.TaskStagePrePlan, models.RunStatusPrePlanRunning, receiver+"/silent")
				require.NoError(t, fixture.db.Model(stage).Update("status", models.TaskStageStatusRunning).Error)
				var first models.TaskResult
				require.NoError(t, fixture.db.First(&first, "task_stage_id = ?", stage.ID).Error)
				second := models.TaskResult{
					TaskStageID: stage.ID, TaskName: "next", TaskURL: receiver + "/next",
					Status: models.TaskResultStatusPending, EnforcementLevel: models.TaskEnforcementMandatory,
				}
				fixture.create(t, &second)
				stage.TaskResults = []models.TaskResult{first, second}
				deps := fixture.stageDeps()
				pass = func(ctx context.Context) { deps.fireStageWebhooks(ctx, stage, run, who.org) }
				failedResultID = first.ID
			}

			done := make(chan struct{})
			var deliveredOnce bool
			watch := startWatchedDeliveryLoop(t, name, func(ctx context.Context) {
				if !deliveredOnce {
					pass(ctx)
					deliveredOnce = true
					close(done)
				}
			})

			started := receiveBefore(t, arrived, 15*time.Second, "webhook request")
			elapsed := receiveBefore(t, ended, 15*time.Second, "webhook timeout")
			require.GreaterOrEqual(t, elapsed, 9*time.Second)
			require.LessOrEqual(t, elapsed, 12*time.Second)
			receiveBefore(t, done, 5*time.Second, "delivery pass")
			require.EqualValues(t, 1, delivered.Load())
			if failedResultID != "" {
				var result models.TaskResult
				require.NoError(t, fixture.db.First(&result, "id = ?", failedResultID).Error)
				require.Equal(t, models.TaskResultStatusUnreachable, result.Status)
			}
			<-time.After(time.Until(started.Add(2 * time.Minute)))
			require.True(t, watch.Live())
			t.Logf("%s ended after %s, then the next delivery completed and the watch stayed live for two minutes", name, elapsed.Round(time.Millisecond))
		})
	}
}

func startWatchedDeliveryLoop(t *testing.T, name string, pass func(context.Context)) *watchdog.Watchdog {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	watch := watchdog.New(testStallLimit)
	run := watchedPass(watch, name, time.Second, nil, func(ctx context.Context, _ time.Time) { pass(ctx) })
	watch.Start()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		watch.Run(ctx, func(line string) { t.Log(line) }, func(status int) {
			t.Errorf("watchdog exited with status %d during %s delivery", status, name)
		})
	}()
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		runEvery(ctx, time.Second, run)
	}()
	t.Cleanup(func() {
		cancel()
		<-loopDone
		<-watchDone
	})
	return watch
}

func receiveBefore[T any](t *testing.T, events <-chan T, timeout time.Duration, event string) T {
	t.Helper()
	select {
	case value := <-events:
		return value
	case <-time.After(timeout):
		t.Fatalf("waiting for %s", event)
		var zero T
		return zero
	}
}

func TestOrchestratorDeliveryLaneCancelsHTTPRequest(t *testing.T) {
	const itemTimeout = time.Second
	var delivered atomic.Int32
	receiver, arrived, ended := silentProviderReceiver(t, "/silent", func(w http.ResponseWriter, path string) {
		if path == "/next" {
			delivered.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	lane := lanes.New(1, time.Minute, itemTimeout)
	org := uuid.New()
	deliveryErrors := make(chan error, 2)
	deliver := func(ctx context.Context, path string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, receiver+path, nil)
		if err == nil {
			// A client without a deadline lets this exercise the lane's own limit.
			var reply *http.Response
			reply, err = http.DefaultClient.Do(req)
			if err == nil {
				err = reply.Body.Close()
			}
		}
		deliveryErrors <- err
	}
	pending := make(chan string, 1)
	watch := startWatchedDeliveryLoop(t, "lane", func(ctx context.Context) {
		select {
		case path := <-pending:
			lanes.Serve(ctx, lane, map[uuid.UUID][]string{org: {path}}, deliver)
		default:
		}
	})
	pending <- "/silent"
	receiveBefore(t, arrived, 5*time.Second, "lane delivery")
	elapsed := receiveBefore(t, ended, itemTimeout+5*time.Second, "lane timeout")
	require.ErrorIs(t, receiveBefore(t, deliveryErrors, 5*time.Second, "first delivery result"), context.DeadlineExceeded)
	require.True(t, lane.Wait(ctx))

	// A lane whose request timed out closes. The next pass admits the
	// same organization again and delivers the item that was still waiting.
	pending <- "/next"
	require.NoError(t, receiveBefore(t, deliveryErrors, 5*time.Second, "next delivery result"))
	require.True(t, lane.Wait(ctx))
	require.EqualValues(t, 1, delivered.Load())
	require.True(t, watch.Live())
	t.Logf("lane canceled the request after %s and delivered the next item on the next pass", elapsed.Round(time.Millisecond))
}
