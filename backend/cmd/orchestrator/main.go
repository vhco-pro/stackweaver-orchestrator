// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/health"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/vcspoll"
	"github.com/michielvha/stackweaver/backend/internal/services/watchdog"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/progress"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/lanes"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// getEnv returns the value of an environment variable or a fallback default.
func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// getEnvInt returns the integer value of an environment variable or a fallback default.
func getEnvInt(key string, fallback int) int {
	if value, ok := os.LookupEnv(key); ok {
		if i, err := strconv.Atoi(value); err == nil {
			return i
		}
	}
	return fallback
}

// databaseConfigFromEnv reads the orchestrator's PostgreSQL settings.
func databaseConfigFromEnv() repository.Config {
	return repository.Config{
		Host:            getEnv("DATABASE_HOST", "localhost"),
		Port:            getEnvInt("DATABASE_PORT", 5432),
		User:            getEnv("DATABASE_USER", "stackweaver"),
		Password:        getEnv("DATABASE_PASSWORD", "stackweaver_password"),
		DBName:          getEnv("DATABASE_NAME", "stackweaver"),
		SSLMode:         getEnv("DATABASE_SSLMODE", "disable"),
		SSLRootCert:     os.Getenv("DATABASE_SSLROOTCERT"),
		SSLCert:         os.Getenv("DATABASE_SSLCERT"),
		SSLKey:          os.Getenv("DATABASE_SSLKEY"),
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 5 * time.Minute,
	}
}

func main() {
	run(defaultSchemaWaitTiming, nil)
}

func run(schemaTiming schemaWaitTiming, passFinished func(string)) {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(context.Background()))
	}
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logLevel := os.Getenv("LOG_LEVEL")
	logger.Init(logLevel)
	startTimeout, err := orchestratorDuration("ORCHESTRATOR_START_TIMEOUT", time.Minute, time.Nanosecond)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	var connectingDatabase atomic.Bool
	startCtx, finishConnecting := startupContext(signalCtx, startTimeout, func() string {
		if connectingDatabase.Load() {
			return "database"
		}
		return "Redis"
	})
	stallAfter, err := orchestratorDuration("ORCHESTRATOR_STALL_AFTER", 5*time.Minute, time.Minute)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	host, port, err := healthAddress()
	if err != nil {
		logger.Fatalf("%v", err)
	}
	watch := watchdog.New(stallAfter)
	metrics, err := configureOrchestratorMetrics(watch)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	if metrics != nil {
		ctx = context.WithValue(ctx, orchestratorMetricsKey{}, metrics)
	}
	const drainPeriod = 10 * time.Second
	drained := make(chan time.Time, 1)
	stopFinished := make(chan struct{})
	writeDeadline := func(line string) { _, _ = fmt.Fprintln(os.Stderr, line) }
	stopOnSignal := context.AfterFunc(signalCtx, func() {
		defer close(stopFinished)
		if !watch.Stop() {
			return
		}
		deadline := time.Now().Add(drainPeriod)
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		cancel()
		if status := watchdog.DrainStatus(drained, timer.C, deadline); status != 0 {
			watchdog.DeadlineExit(status, fmt.Sprintf("orchestrator: drain did not finish in %s; exiting", drainPeriod), writeDeadline, os.Exit)
		}
	})
	defer func() {
		drained <- time.Now()
		// Once the stop callback starts, it owns the exit if the drain deadline wins.
		if !stopOnSignal() {
			<-stopFinished
		}
	}()
	pollSettings, err := vcspoll.SettingsFrom(os.LookupEnv)
	if err != nil {
		logger.Fatalf("Configuring VCS polling: %v", err)
	}
	logger.Infof("STACKWEAVER_VCS_POLLING enabled=%t, poll interval=%s", pollSettings.Enabled, pollSettings.Interval)

	if _, err := gitremote.PrivateHostsFromEnv(); err != nil {
		logger.Fatalf("Configuring Generic Git: %v", err)
	}

	// The audit schema is process-wide and fixed by its first read, so it is set before any query.
	if err := configureAuditSchema(os.Getenv); err != nil {
		logger.Fatalf("%v", err)
	}

	// The largest time limit, which the sweeps below apply as the API does (#1618, D4).
	if _, err := settings.RunTimeoutMax(os.Getenv); err != nil {
		logger.Fatalf("Invalid time limit settings: %v", err)
	}

	// Initialize GitHub App Manager. A configured
	// key file that cannot be used stops the orchestrator here, before anything is contacted.
	githubAppManager, err := vcs.NewGitHubAppManager()
	if errors.Is(err, vcs.ErrGitHubAppKeyFile) {
		logger.Fatalf("Refusing to start: %v", err)
	}
	if err != nil {
		logger.Warnf("Initializing GitHub App Manager: %v (GitHub PR status checks will be disabled)", err)
	}

	// Validate the Redis settings and read TLS files before binding the health port.
	redisConfig, err := queue.Prepare(queue.ConfigFromEnv())
	if err != nil {
		logger.Fatalf("Reading the Redis configuration: %v", err)
	}

	probe := &databaseProbe{}
	probes := health.OrchestratorHandler(watch, health.NewReadiness(probe))
	stopHealth, err := health.Serve(startCtx, health.ListenAddr(host, port), metrics.withProbes(probes))
	if err != nil {
		finishConnecting()
		logger.Fatalf("%v", err)
	}
	defer stopHealth()

	redisQueue, _, err := queue.WaitFor(startCtx, redisConfig, 0)
	if err != nil {
		finishConnecting()
		logger.Fatalf("Failed to connect to Redis: %v", err)
	}
	defer func() {
		if err := redisQueue.Close(); err != nil {
			logger.Warnf("Failed to close Redis queue: %v", err)
		}
	}()

	connectingDatabase.Store(true)
	dbConfig := databaseConfigFromEnv()
	connector, err := repository.Connector(dbConfig)
	if err != nil {
		finishConnecting()
		logger.Fatalf("Failed to connect to database: %v", err)
	}
	db, err := repository.OpenDatabaseContext(startCtx, dbConfig, connector)
	finishConnecting()
	if err != nil {
		logger.Fatalf("Failed to connect to database: %v", err)
	}
	pool, err := db.DB()
	if err != nil {
		logger.Fatalf("Getting the database pool: %v", err)
	}
	metrics.describePool(pool)
	probe.db = repository.OpenProbe(dbConfig, connector)
	defer func() { _ = probe.db.Close() }()
	// Every stored secret is sealed and opened through this keyring. The key record picks the key it
	// seals with once the database schema is ready.
	keyring := encryptionkey.Process()
	probe.checkLease = keyring.CheckLease
	// A run the orchestrator creates (a run trigger's) wakes its pool's launchers once committed
	// (#933, AC19); the routing sweep below stays the safety net for a lost wakeup.
	repository.SetRunWaker(wakeup.PoolWaker(redisQueue.Client()))

	runRepo := repository.NewRunRepository(db)
	workspaceRepo := repository.NewWorkspaceRepository(db)
	configVersionRepo := repository.NewConfigurationVersionRepository(db)
	vcsConnectionRepo := repository.NewVCSConnectionRepository(db)
	ansibleJobRepo := repository.NewAnsibleJobRepository(db)
	vcsObserver := vcs.NewObserver(repository.NewVCSConnectionHealthRepository(db).RecordCall)
	if metrics != nil {
		vcsObserver.CountCalls(metrics.vcs.Count)
	}
	// The status service calls GitHub for a connection too, so it is created with the observer in place.
	var statusService *vcs.GitHubStatusService
	if githubAppManager != nil {
		githubAppManager.SetObserver(vcsObserver)
	}
	if githubAppManager != nil && githubAppManager.IsEnabled() {
		if appService := githubAppManager.GetService(); appService != nil {
			statusService = vcs.NewGitHubStatusService(appService)
			logger.Info("GitHub status check service initialized for PR status checks")
		}
	}

	updateVCSTokens := func(ctx context.Context, conn *models.VCSConnection) error {
		return vcsConnectionRepo.WithContext(ctx).UpdateRefreshedTokens(conn, keyring.Decrypt)
	}

	// Initialize Azure DevOps Manager and status service for PR status checks
	var adoStatusService *vcs.AzureDevOpsStatusService
	azureDevOpsManager, adoErr := vcs.NewAzureDevOpsManager()
	if azureDevOpsManager != nil {
		azureDevOpsManager.SetObserver(vcsObserver)
	}
	if adoErr != nil {
		logger.Warnf("Failed to initialize Azure DevOps Manager: %v (ADO PR status checks will be disabled)", adoErr)
	} else if azureDevOpsManager != nil && azureDevOpsManager.IsEnabled() {
		adoStatusService = vcs.NewAzureDevOpsStatusService(azureDevOpsManager, updateVCSTokens)
		logger.Info("Azure DevOps status check service initialized for PR status checks")
	}

	// Create a provider registry for ADO token refresh
	vcsRegistry := vcs.NewProviderRegistry(githubAppManager, azureDevOpsManager, updateVCSTokens, keyring)

	if err := vcsRegistry.ConfigureGit(repository.NewGitRemoteRepository(db, keyring), vcsObserver); err != nil {
		logger.Fatalf("Configuring Generic Git: %v", err)
	}
	notificationSvc := newNotificationService(db, keyring, redisQueue)

	// change_request:created delivery (tfe_team_notification_configuration). The audience is every team
	// that can reach the change request's workspace, which is an rbac question (a union of direct,
	// project, org-wide and owners access), so it is resolved here and passed into the notifier: core
	// must not import backend.
	changeRequestRepo := repository.NewChangeRequestRepository(db)
	changeRequestUserRepo := repository.NewUserRepository(db)
	changeRequestRBAC := rbac.NewServiceWithTeams(
		repository.NewOrganizationRepository(db),
		repository.NewTeamRepository(db),
		repository.NewProjectRepository(db),
	)

	// Run-task stage driver (tfe_organization_run_task family): fires signed stage webhooks, sweeps
	// timeouts, and continues gated runs. Uses the SAME encryptionkey-resolved crypto as the API
	// (see the notification comment above - the fail-open VCS derivation must not sign webhooks),
	// both for decrypting snapshot HMAC keys and for minting the callback access tokens.
	taskStageRepo := repository.NewTaskStageRepository(db)
	taskResultRepo := repository.NewTaskResultRepository(db)
	taskProgress, taskCap := taskTimeouts()
	taskDeps := &taskStageDeps{
		runRepo:         runRepo,
		stageRepo:       taskStageRepo,
		resultRepo:      taskResultRepo,
		configVerRepo:   configVersionRepo,
		orgRepo:         repository.NewOrganizationRepository(db),
		userRepo:        changeRequestUserRepo,
		taskSvc:         runtask.NewService(keyring),
		taskRepo:        repository.NewRunTaskRepository(db),
		engine:          runtask.NewEngine(runRepo, taskStageRepo),
		appURL:          os.Getenv("STACKWEAVER_APP_URL"),
		apiURL:          os.Getenv("STACKWEAVER_API_URL"),
		progressTimeout: taskProgress,
		maxDuration:     taskCap,
		lanes:           newDeliveryLanes(),
	}
	runNotifications := &runNotifier{runs: runRepo, notifier: notificationSvc, lanes: newDeliveryLanes()}
	changeRequestNotifications := &changeRequestNotifier{
		changeRequests: changeRequestRepo, rbac: changeRequestRBAC, users: changeRequestUserRepo,
		notifier: notificationSvc, lanes: newDeliveryLanes(),
	}

	// AUD-132: track the worker goroutines so SIGTERM waits for their current iteration to finish
	// (drain) instead of returning immediately and killing in-flight DB writes mid-statement.
	var wg sync.WaitGroup

	// The API migrates the schema; on an upgrade this process can start first. Nothing below runs
	// against the previous release's schema, and a stop signal still ends the wait.
	if _, err := schema.BinaryVersion(); err != nil {
		logger.Fatalf("Refusing to start: %v", err)
	}
	err = waitForDatabaseSchema(signalCtx, db, keyring, schemaTiming)
	if errors.Is(err, errSchemaWaitTimeout) {
		line := fmt.Sprintf("orchestrator: start timeout of %s reached while waiting for the database schema; exiting", schemaTiming.failureWindow)
		watchdog.DeadlineExit(1, line, writeDeadline, os.Exit)
	}
	if errors.Is(err, repository.ErrEncryptionKeyRefused) {
		logger.Fatalf("Refusing to start: %v", err)
	}
	var newer *schema.NewerVersionError
	if errors.As(err, &newer) {
		logger.Fatalf("Refusing to start: %v", err)
	}
	if err != nil || signalCtx.Err() != nil {
		return
	}
	keyLease := repository.NewEncryptionKeyLease(db, keyring, "orchestrator")
	renewCtx, stopRenewing := context.WithTimeout(signalCtx, schemaTiming.checkTimeout)
	err = keyLease.Renew(renewCtx)
	stopRenewing()
	if signalCtx.Err() != nil {
		return
	}
	if err != nil {
		logger.Fatalf("Starting the encryption key heartbeat: %v", err)
	}
	terraformHandlers.SetTaskTokenSigningKeys(repository.EncryptionSigningKeys(db, keyring))
	models.SetPlanOutputSealer(keyring)
	if !watch.Start() {
		return
	}
	wg.Go(func() { keyLease.Run(ctx, logger.Warnf) })
	go watch.Run(ctx, writeDeadline, os.Exit)

	startLoop := func(name, description string, interval time.Duration, pass func(context.Context, time.Time)) {
		watched := watchedPass(watch, name, interval, passFinished, pass)
		wg.Go(func() {
			logger.Infof("Orchestrator started - %s", description)
			runEvery(ctx, interval, watched)
		})
	}
	sweepAtStart := watchedPass(watch, "start-sweeps", 0, passFinished, func(ctx context.Context, _ time.Time) {
		// Runs a retired queue runner was handed are offered to launchers (#933, D14).
		if err := sweepQueueDispatches(ctx, runRepo, 0); err != nil {
			metrics.recordError("release_queue_dispatch")
			logger.Errorf("Error sweeping queue dispatches at start: %v", err)
		}
		progress.Report(ctx)
		if err := sweepPoollessJobs(ctx, db, redisQueue.Client()); err != nil {
			metrics.recordError("sweep_poolless_jobs")
			logger.Errorf("Error sweeping pool-less Ansible jobs at start: %v", err)
		}
		progress.Report(ctx)
		if err := sweepSyncsOfDeletedPools(ctx, db); err != nil {
			metrics.recordError("sweep_deleted_pool_syncs")
			logger.Errorf("Error sweeping the syncs of deleted agent pools at start: %v", err)
		}
	})
	wg.Go(func() {
		if signalCtx.Err() != nil {
			return
		}
		sweepAtStart(ctx, time.Now())
		watch.Retire("start-sweeps")
		if signalCtx.Err() != nil {
			return
		}

		startLoop("pending-runs", "processing pending runs", 5*time.Second, func(ctx context.Context, _ time.Time) {
			if err := processPendingRuns(ctx, db, redisQueue, runRepo); err != nil {
				logger.Errorf("Error processing pending runs: %v", err)
			}
		})

		startLoop("cleanup", "cleaning up waiting plans, stuck runs and jobs", cleanupInterval, func(ctx context.Context, now time.Time) {
			discardWaitingPlans(ctx, runRepo, now)
			progress.Report(ctx)
			if err := cleanupStuckRuns(ctx, runRepo); err != nil {
				logger.Errorf("Error cleaning up stuck runs: %v", err)
			}
			progress.Report(ctx)
			if err := cleanupStuckAnsibleJobs(ctx, ansibleJobRepo); err != nil {
				logger.Errorf("Error cleaning up stuck Ansible jobs: %v", err)
			}
			progress.Report(ctx)
			if err := sweepQueueDispatches(ctx, runRepo, 5*time.Minute); err != nil {
				metrics.recordError("release_queue_dispatch")
				logger.Errorf("Error sweeping queue dispatches: %v", err)
			}
			progress.Report(ctx)
			if err := sweepPoollessJobs(ctx, db, redisQueue.Client()); err != nil {
				metrics.recordError("sweep_poolless_jobs")
				logger.Errorf("Error sweeping pool-less Ansible jobs: %v", err)
			}
			progress.Report(ctx)
			if err := sweepSyncsOfDeletedPools(ctx, db); err != nil {
				metrics.recordError("sweep_deleted_pool_syncs")
				logger.Errorf("Error sweeping the syncs of deleted agent pools: %v", err)
			}
		})

		startLoop("run-secret-records", "emptying expired run secret records", time.Hour, func(ctx context.Context, now time.Time) {
			if err := sweepRunSecretRecords(ctx, db, now); err != nil {
				logger.Errorf("Emptying expired run secret records: %v", err)
			}
		})

		startLoop("pr-status", "updating PR status checks", 10*time.Second, func(ctx context.Context, _ time.Time) {
			if err := updatePRStatusChecks(ctx, runRepo, workspaceRepo, configVersionRepo, vcsConnectionRepo, statusService, adoStatusService, vcsRegistry); err != nil {
				logger.Errorf("Error updating PR status checks: %v", err)
			}
		})

		startLoop("run-notifications", "delivering run notifications", 10*time.Second, func(ctx context.Context, _ time.Time) {
			runNotifications.process(ctx)
		})
		startLoop("change-request-notifications", "delivering change request notifications", 10*time.Second, func(ctx context.Context, _ time.Time) {
			changeRequestNotifications.process(ctx)
		})

		// A stage boundary is inside the run's critical path, so this ticks every five seconds.
		startLoop("task-stages", "driving run-task stages", 5*time.Second, func(ctx context.Context, _ time.Time) {
			processTaskStages(ctx, taskDeps)
		})

		startLoop("run-triggers", "firing run triggers", 10*time.Second, func(ctx context.Context, _ time.Time) {
			if err := processRunTriggers(ctx, runRepo); err != nil {
				logger.Errorf("Error firing run triggers: %v", err)
			}
		})

		// Poll the repositories behind VCS connections, for what no webhook delivered.
		poller := newVCSPoller(db, redisQueue, vcsRegistry, statusService, adoStatusService, pollSettings, keyring)
		vcsReporter := watch.Register("vcs-polling", vcspoll.TickInterval)
		wg.Go(func() { poller.Run(ctx, vcsReporter) })

		identityReporter := watch.Register("repository-identity", repositoryIdentityInterval)
		wg.Go(func() { runRepositoryIdentityFill(ctx, db, vcsRegistry, identityReporter) })

		// Delete ended job tokens past their retention, every hour.
		tokenReporter := watch.Register("job-token-cleanup", jobTokenSweepInterval)
		wg.Go(func() { runJobTokenSweep(ctx, repository.NewAPIKeyRepository(db), tokenReporter) })
	})

	// Only a stop that won the watchdog's state transition cancels ctx.
	// If a stall won, the watchdog owns the exit.
	<-ctx.Done()
	wg.Wait()
	for _, l := range []*lanes.Lanes{taskDeps.lanes, runNotifications.lanes, changeRequestNotifications.lanes} {
		l.Wait(context.Background())
	}
}

// dispatchPage bounds the runs one dispatch pass handles.
const dispatchPage = 50

func processPendingRuns(ctx context.Context, db *gorm.DB, redisQueue *queue.RedisQueue, runRepo *repository.RunRepository) error {
	metrics := metricsFrom(ctx)
	// No end of a run reaches its preparation by itself (cancel, discard, supersede, abandon), so the
	// pass cancels the prepare item of a run that no longer waits.
	if n, err := repository.NewPreparationRepository(db).CancelEndedItems(ctx); err != nil {
		metrics.recordError("cancel_preparations")
		logger.Errorf("Canceling the preparations of ended runs: %v", err)
	} else if n > 0 {
		logger.Infof("Canceled the preparations of %d ended runs", n)
	}

	// Runs that wait for a launcher to start their plan or their apply. How long one has waited does
	// not matter here: the API's runner monitor ends a run that nothing will start.
	runs, err := runRepo.ListForDispatch(dispatchPage)
	if err != nil {
		metrics.recordError("list_pending_runs")
		return fmt.Errorf("listing runs to dispatch: %w", err)
	}

	for _, run := range runs {
		// Reload run to check if status changed (might have been cancelled or failed)
		// This prevents enqueueing runs that were cancelled/failed between the query and now
		reloadedRun, err := runRepo.GetByID(run.ID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				metrics.routed("skipped_gone")
			} else {
				metrics.routed("error")
				metrics.recordError("reload_run")
			}
			logger.Errorf("Reloading run %s: %v", run.ID, err)
			progress.Report(ctx)
			continue
		}

		// Skip if run is no longer dispatchable (might have been cancelled, failed, or started).
		// "applying" status means plan-and-apply run is ready for apply phase;
		// "pre_plan_completed" means its pre_plan task stage passed and the plan can dispatch.
		if reloadedRun.Status != models.RunStatusPending && reloadedRun.Status != models.RunStatusApplying &&
			reloadedRun.Status != models.RunStatusPrePlanCompleted {
			metrics.routed("skipped_gone")
			logger.Infof("Skipping enqueue for run %s - status changed to %s", reloadedRun.ID, reloadedRun.Status)
			progress.Report(ctx)
			continue
		}

		routeAndConfigure(ctx, db, redisQueue.Client(), reloadedRun)
		progress.Report(ctx)
	}

	return nil
}

// routeAndConfigure gives a dispatchable run, read with its workspace and project, its pool and requests the
// configuration it waits for. The pass serves every organization, so a run whose workspace, project or
// organization is being deleted is left for the next pass.
func routeAndConfigure(ctx context.Context, db *gorm.DB, rdb *redis.Client, run *models.Run) {
	metrics := metricsFrom(ctx)
	parents := &models.WorkItem{OrganizationID: run.Workspace.Project.OrganizationID, ProjectID: &run.Workspace.ProjectID, RunID: &run.ID}
	if err := repository.NewWorkItemRepository(db).CheckParents(ctx, parents); errors.Is(err, repository.ErrWorkItemParentGone) || errors.Is(err, repository.ErrWorkItemParentDeleting) {
		metrics.routed("skipped_gone")
		logger.Infof("Run %s is left as it is: %v", run.ID, err)
		return
	} else if err != nil {
		metrics.routed("error")
		metrics.recordError("read_run_parents")
		logger.Errorf("Reading what run %s belongs to: %v", run.ID, err)
		return
	}
	// Route the run (#933, D9): the customer pool the level rule resolves, or the
	// organization's hosted pool when everything resolves to remote. Nothing is enqueued: a
	// launcher of the pool is offered the run through its heartbeat, and one holding a long
	// poll is woken for it. Only an unreserved run is re-stamped, so routing never moves a run
	// a launcher already holds.
	if err := routeRun(ctx, db, rdb, run); err != nil {
		logger.Errorf("Routing run %s: %v", run.ID, err)
	}
	// A VCS-backed run without a configuration version waits for the configuration_snapshot
	// work item that captures it (#933, decision 18); the executor never clones.
	if err := requestRunConfiguration(ctx, db, rdb, run); errors.Is(err, repository.ErrWorkItemParentGone) || errors.Is(err, repository.ErrWorkItemParentDeleting) {
		logger.Infof("Run %s gets no configuration: its workspace, project or organization is being deleted or was deleted", run.ID)
	} else if err != nil {
		metrics.recordError("request_run_configuration")
		logger.Errorf("Requesting the configuration of run %s: %v", run.ID, err)
	}
}

// requestRunConfiguration creates the configuration_snapshot work item of a run waiting for its
// plan whose configuration version is fetching (#938), or, once that snapshot has a preparation, the
// prepare item it lacks. A VCS run with no configuration version at
// all, from before #938 or written by an older API replica during a rolling deploy, is converted
// first: it gets a fetching version for its branch head, attached only while it still has none,
// so a run another process converted is left as it is. A run whose capture is already waiting or
// running keeps it. A run that was deleted since the caller read it is repository.ErrWorkItemParentGone.
func requestRunConfiguration(ctx context.Context, db *gorm.DB, rdb *redis.Client, run *models.Run) error {
	// The next pass asks again for what a delete refuses.
	ctx = repository.WithoutParentWait(ctx)
	// Every query, the upgrade conversion and the capture request included, follows ctx.
	db = db.WithContext(ctx)
	err := requestFetchingConfiguration(ctx, db, rdb, run)
	if err == nil {
		return nil
	}
	var left int64
	if readErr := db.Model(&models.Run{}).Where("id = ?", run.ID).Count(&left).Error; readErr == nil && left == 0 {
		return repository.ErrWorkItemParentGone
	}
	return err
}

// requestFetchingConfiguration is requestRunConfiguration for a run that exists. db follows ctx.
func requestFetchingConfiguration(ctx context.Context, db *gorm.DB, rdb *redis.Client, run *models.Run) error {
	if run.Status == models.RunStatusApplying {
		return nil
	}
	cvID := run.ConfigurationVersionID
	if cvID == nil {
		var ws models.Workspace
		if err := db.Select("id", "vcs_connection_id", "vcs_repository").First(&ws, "id = ?", run.WorkspaceID).Error; err != nil {
			return fmt.Errorf("loading workspace %s: %w", run.WorkspaceID, err)
		}
		if ws.VCSConnectionID == nil || ws.VCSRepository == "" {
			return nil
		}
		err := db.Transaction(func(tx *gorm.DB) error {
			return repository.AttachFetchingVersion(tx, run)
		})
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			return nil
		}
		if err != nil {
			return err
		}
		cvID = run.ConfigurationVersionID
	}
	var cv models.ConfigurationVersion
	if err := db.Select("id", "status", "preparation_settings").First(&cv, "id = ?", *cvID).Error; err != nil {
		return fmt.Errorf("loading configuration version %s: %w", *cvID, err)
	}
	if cv.Status != models.ConfigurationVersionStatusFetching {
		return nil
	}
	// A version with a tool stays fetching while it is prepared: its snapshot is not asked for again.
	if cv.PreparationSettings != nil {
		prepared, err := repository.NewPreparationRepository(db).RequestMissingItem(ctx, run.ID, cv.ID)
		if err != nil || prepared {
			return err
		}
	}
	_, err := ansible.NewWorkItemService(db, rdb).RequestConfigurationSnapshot(ctx, run)
	return err
}

// watchedPass records active and idle time around a pass and routes its progress to the same loop.
func watchedPass(watch *watchdog.Watchdog, name string, interval time.Duration, finished func(string), pass func(context.Context, time.Time)) func(context.Context, time.Time) {
	reporter := watch.Register(name, interval)
	return func(ctx context.Context, tick time.Time) {
		reporter.Start(time.Now())
		pass(progress.WithReporter(ctx, func() { reporter.Report(time.Now()) }), tick)
		reporter.Finish(time.Now())
		if finished != nil {
			finished(name)
		}
	}
}

func runEvery(ctx context.Context, interval time.Duration, pass func(context.Context, time.Time)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			pass(ctx, now)
		}
	}
}

const cleanupInterval = time.Minute

func discardWaitingPlans(ctx context.Context, runs *repository.RunRepository, now time.Time) {
	if _, err := runs.DiscardStaleOrExpiredPlans(ctx, now, 100); err != nil {
		metricsFrom(ctx).recordError("discard_waiting_plans")
		logger.Errorf("Error discarding stale or expired plans: %v", err)
	}
}

// processRunTriggers queues the downstream runs and marks their source fired in one transaction
// per source. Missing targets and targets without a usable latest configuration are skipped.
func processRunTriggers(ctx context.Context, runRepo *repository.RunRepository) error {
	applied, err := runRepo.WithContext(ctx).ListAppliedWithUnfiredTriggers(50)
	if err != nil {
		return fmt.Errorf("listing applied runs with unfired triggers: %w", err)
	}
	for i := range applied {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		src := &applied[i]
		var wakes []func()
		err := runRepo.WithTriggerClaim(ctx, src.ID, func(tx *gorm.DB) error {
			progress.Report(ctx)
			triggers, err := repository.NewRunTriggerRepository(tx).ListBySourceable(src.WorkspaceID)
			progress.Report(ctx)
			if err != nil {
				return fmt.Errorf("listing triggers for source workspace %s: %w", src.WorkspaceID, err)
			}
			workspaces := repository.NewWorkspaceRepository(tx)
			versions := repository.NewConfigurationVersionRepository(tx)
			for _, trigger := range triggers {
				wake, err := createTriggeredRun(ctx, tx, src, trigger, workspaces, versions)
				progress.Report(ctx)
				if err != nil {
					return fmt.Errorf("processing trigger %s for workspace %s: %w", trigger.ID, trigger.WorkspaceID, err)
				}
				if wake != nil {
					wakes = append(wakes, wake)
				}
			}
			return nil
		})
		progress.Report(ctx)
		if err != nil {
			logger.Errorf("Run triggers for source %s: %v", src.ID, err)
			if err := runRepo.WithContext(ctx).RecordTriggerAttempt(src.ID); err != nil {
				logger.Errorf("Recording the run trigger attempt for source %s: %v", src.ID, err)
			}
			progress.Report(ctx)
			continue
		}
		for _, wake := range wakes {
			wake()
			progress.Report(ctx)
		}
	}
	return nil
}

func createTriggeredRun(ctx context.Context, tx *gorm.DB, src *models.Run, trigger models.RunTrigger,
	workspaces *repository.WorkspaceRepository, versions *repository.ConfigurationVersionRepository,
) (func(), error) {
	for attempt := 0; ; attempt++ {
		target, err := workspaces.GetByID(trigger.WorkspaceID)
		progress.Report(ctx)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil //nolint:nilnil // The target workspace is gone: there is no run to create.
		}
		if err != nil {
			return nil, fmt.Errorf("reading the target workspace: %w", err)
		}
		// Judge the version under the workspace lock, so a capture cannot commit a newer one
		// between the check and the run.
		err = repository.LockRunCreation(tx, target.ID, target.ProjectID)
		progress.Report(ctx)
		if attempt == 0 && errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// The settings may have changed while this waited for the lock: a run never applies by itself
		// once that is turned off.
		target, err = workspaces.GetByID(trigger.WorkspaceID)
		progress.Report(ctx)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil //nolint:nilnil // The target workspace is gone: there is no run to create.
		}
		if err != nil {
			return nil, fmt.Errorf("reading the target workspace again: %w", err)
		}
		// A trigger runs the latest version only if that version can be applied (#1297).
		latest, err := versions.GetLatestByWorkspaceID(target.ID)
		progress.Report(ctx)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			logger.Warnf("Skipping run trigger %s for workspace %s: no configuration version", trigger.ID, target.ID)
			return nil, nil //nolint:nilnil // The target has no configuration to run yet.
		}
		if err != nil {
			return nil, fmt.Errorf("reading the target configuration: %w", err)
		}
		if latest.Status != models.ConfigurationVersionStatusUploaded || latest.Speculative {
			logger.Warnf("Skipping run trigger %s for workspace %s: latest configuration %s has status %s (speculative: %t)",
				trigger.ID, target.ID, latest.ID, latest.Status, latest.Speculative)
			return nil, nil //nolint:nilnil // The latest configuration cannot be applied.
		}
		run := &models.Run{
			WorkspaceID: target.ID, ConfigurationVersionID: &latest.ID, CreatedBy: src.CreatedBy,
			Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
			AutoApplyAfterPlan: true,
			// An uploaded configuration waits for confirmation: nothing shows that its uploader
			// may apply.
			AutoApply:   target.AutoApplyRunTrigger && latest.Source == "tfe-vcs",
			AgentPoolID: target.AgentPoolID,
			Source:      models.RunSourceAPI,
		}
		wake, err := repository.CreateRunInTransaction(tx, run, target.ProjectID)
		if err != nil {
			return nil, err
		}
		return func() {
			wake()
			logger.Infof("Run trigger %s queued run %s in workspace %s after source %s applied",
				trigger.ID, run.ID, target.ID, src.ID)
		}, nil
	}
}

// cleanupStuckRuns releases overdue workspace holds and marks timed-out running runs as failed.
func cleanupStuckRuns(ctx context.Context, runRepo *repository.RunRepository) error {
	metrics := metricsFrom(ctx)
	// Find runs running longer than their run timeout, resolved by the level rule down to the
	// deployment default, at most the operator's maximum. The API's runner monitor ends the waiting
	// runs that nothing will start.
	limits := settings.RunTimeoutLimits(os.Getenv)
	// One that cannot be released now is tried again in the next pass, and keeps nothing else waiting.
	unreported, err := runRepo.WithContext(ctx).FindOverdueHolds(limits)
	progress.Report(ctx)
	if err != nil {
		metrics.recordError("find_overdue_holds")
		logger.Errorf("Finding ended applies that never reported their stop: %v", err)
	}
	for i := range unreported {
		released, err := runRepo.WithContext(ctx).ReleaseOverdueHold(unreported[i].ID, limits)
		progress.Report(ctx)
		if err != nil {
			metrics.recordError("release_overdue_hold")
			logger.Errorf("Releasing the workspace of ended run %s: %v", unreported[i].ID, err)
			continue
		}
		if released {
			logger.Warnf("Released the workspace of ended run %s, whose launcher never confirmed that its apply stopped", unreported[i].ID)
		}
	}
	stuckRuns, err := runRepo.FindStuckRunsWithDefault(limits)
	if err != nil {
		metrics.recordError("find_stuck_runs")
		return fmt.Errorf("finding stuck runs: %w", err)
	}

	if len(stuckRuns) == 0 {
		return nil
	}

	logger.Infof("Found %d stuck run(s), marking as failed", len(stuckRuns))

	for _, run := range stuckRuns {
		timeout := settings.EffectiveWorkspaceRunTimeout(&run.Workspace, limits).Value
		errorMessage := fmt.Sprintf("Run exceeded timeout of %d seconds and was automatically cancelled", timeout)

		// FailOverdue checks again, so a run that finished or was given more time since is left alone.
		failed, err := runRepo.FailOverdue(run.ID, run.Status, errorMessage, limits)
		if err != nil {
			metrics.recordError("fail_stuck_run")
			logger.Errorf("Marking run %s as failed: %v", run.ID, err)
			progress.Report(ctx)
			continue
		}
		if !failed {
			progress.Report(ctx)
			continue
		}

		metrics.workFailed("tofu_run", "timeout", 1)
		logger.Infof("Marked stuck run %s as failed: %s", run.ID, errorMessage)
		progress.Report(ctx)
	}

	return nil
}

// sweepQueueDispatches re-dispatches runs a retired queue runner was handed and never started
// (#933, D14): at start every one, then those claimed five minutes ago or more, so a run an old
// orchestrator enqueued during a rolling upgrade is offered to a launcher instead of stranded.
func sweepQueueDispatches(ctx context.Context, runRepo *repository.RunRepository, olderThan time.Duration) error {
	n, err := runRepo.ReleaseQueueDispatches(olderThan)
	if err != nil {
		return fmt.Errorf("releasing queue dispatches: %w", err)
	}
	if n > 0 {
		metricsFrom(ctx).workRecovered("queue_dispatch_released", n)
		logger.Infof("Re-dispatched %d run(s) claimed onto a retired queue", n)
	}
	return nil
}

// poollessJobsPerSweep bounds the jobs, or the syncs of deleted pools, one sweep handles.
const poollessJobsPerSweep = 200

// sweepPoollessJobs gives a pending Ansible job that carries no pool its organization's hosted pool
// and wakes that pool's launchers (#933, D9, AC58). Only a launch stamps a pool, so a job a release
// before the launchers queued would otherwise never be offered after an upgrade. A job that waited on a
// customer pool that was deleted is failed first, not moved to another pool. rdb may be nil.
func sweepPoollessJobs(ctx context.Context, db *gorm.DB, rdb *redis.Client) error {
	failed, err := repository.NewAnsibleJobRepository(db.WithContext(ctx)).FailJobsOfDeletedPools()
	if err != nil {
		return err
	}
	if failed > 0 {
		metricsFrom(ctx).workFailed("ansible_job", "pool_deleted", failed)
		logger.Infof("Failed %d pending Ansible job(s) whose agent pool was deleted", failed)
	}
	var stray []struct {
		ID             uuid.UUID
		OrganizationID uuid.UUID
	}
	err = db.WithContext(ctx).Table("ansible_jobs").
		Select("ansible_jobs.id, projects.organization_id").
		Joins("JOIN projects ON projects.id = ansible_jobs.project_id AND projects.deleted_at IS NULL").
		Where("ansible_jobs.status = ? AND ansible_jobs.agent_pool_id IS NULL AND ansible_jobs.agent_pool_source NOT IN ?",
			models.AnsibleJobStatusPending, repository.CustomerPoolSources).
		Limit(poollessJobsPerSweep).Scan(&stray).Error
	if err != nil {
		return fmt.Errorf("listing pending jobs without a pool: %w", err)
	}
	woken := map[uuid.UUID]bool{}
	for _, j := range stray {
		pool, _, err := repository.HostedPoolOf(db, j.OrganizationID)
		if err != nil {
			return err
		}
		stamped := db.WithContext(ctx).Model(&models.AnsibleJob{}).
			Where("id = ? AND status = ? AND agent_pool_id IS NULL", j.ID, models.AnsibleJobStatusPending).Update("agent_pool_id", pool)
		if stamped.Error != nil {
			return fmt.Errorf("stamping job %s with its hosted pool: %w", j.ID, stamped.Error)
		}
		metricsFrom(ctx).workRecovered("poolless_job_stamped", stamped.RowsAffected)
		if rdb != nil && !woken[pool] {
			wakeup.Publish(ctx, rdb, wakeup.KeyForPool(pool.String(), true))
			woken[pool] = true
		}
		progress.Report(ctx)
	}
	if len(stray) > 0 {
		logger.Infof("Gave %d pending Ansible job(s) without a pool their hosted pool", len(stray))
	}
	return nil
}

// syncPoolDeleted is the error of a sync whose pool was deleted while the sync waited for it.
const syncPoolDeleted = "The agent pool this sync waited for was deleted before the sync started. " +
	"Sync again to run it on the pool the settings now select."

// sweepSyncsOfDeletedPools fails the syncs that wait on an agent pool that was deleted, as sweepPoollessJobs
// fails the jobs. A work item keeps the id of its deleted pool, and no launcher is ever offered it.
func sweepSyncsOfDeletedPools(ctx context.Context, db *gorm.DB) error {
	var waiting []models.WorkItem
	err := db.WithContext(ctx).
		Where("status = ? AND runner_id IS NULL AND agent_pool_id IS NOT NULL", models.WorkItemStatusPending).
		// A preparation waits for its run, which the dispatch moves to another pool.
		Where("kind <> ?", models.WorkItemConfigurationPrepare).
		Where("NOT EXISTS (SELECT 1 FROM agent_pools WHERE agent_pools.id = work_items.agent_pool_id)").
		Order("created_at").Limit(poollessJobsPerSweep).Find(&waiting).Error
	if err != nil {
		return fmt.Errorf("listing the syncs of deleted agent pools: %w", err)
	}
	runtime := ansible.NewWorkItemRuntime(db, nil, nil)
	var errs []error // one sync that cannot be ended does not keep the others waiting
	for i := range waiting {
		finished, err := runtime.FinishedContext(ctx, &waiting[i], models.WorkItemStatusFailed, syncPoolDeleted, nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("ending sync %s: %w", waiting[i].ID, err))
		} else if finished {
			metricsFrom(ctx).workFailed("work_item", "pool_deleted", 1)
			logger.Infof("Failed sync %s, whose agent pool was deleted", waiting[i].ID)
		}
		progress.Report(ctx)
	}
	return errors.Join(errs...)
}

// cleanupStuckAnsibleJobs recovers Ansible jobs whose executor died mid-run, leaving them stuck
// in `running` forever (AUD-016 - Ansible previously had no stuck-job recovery at all). A
// running job has the time limit its claim stored; the deployment default covers a job an earlier
// release claimed without one. The job is not marked as stopped by its limit: its
// launcher never said that it stopped the play (#1618, D2).
func cleanupStuckAnsibleJobs(ctx context.Context, jobRepo *repository.AnsibleJobRepository) error {
	metrics := metricsFrom(ctx)
	limits := settings.RunTimeoutLimits(os.Getenv)
	stuckJobs, err := jobRepo.FindStuckJobs(limits, apikey.JobTokenGrace)
	if err != nil {
		metrics.recordError("find_stuck_jobs")
		return fmt.Errorf("finding stuck Ansible jobs: %w", err)
	}
	if len(stuckJobs) == 0 {
		return nil
	}

	logger.Infof("Found %d stuck ansible job(s), marking as failed", len(stuckJobs))
	for _, job := range stuckJobs {
		msg := fmt.Sprintf("The job did not report back within its time limit of %s and %d minutes. "+
			"Its launcher is presumed lost; the play may still be running on the hosts.",
			settings.FormatTimeLimit(settings.JobTimeLimit(&job, limits).Value), int(apikey.JobTokenGrace.Minutes()))
		ok, failErr := jobRepo.FailIfRunning(job.ID, msg)
		progress.Report(ctx)
		if failErr != nil {
			metrics.recordError("fail_stuck_job")
			logger.Errorf("Marking stuck Ansible job %s as failed: %v", job.ID, failErr)
			continue
		}
		if ok {
			metrics.workFailed("ansible_job", "timeout", 1)
			logger.Infof("Marked stuck Ansible job %s as failed", job.ID)
		}
	}
	return nil
}

// updatePRStatusChecks polls for PR runs and updates their VCS status checks (GitHub and Azure DevOps)
func updatePRStatusChecks(
	ctx context.Context,
	runRepo *repository.RunRepository,
	workspaceRepo *repository.WorkspaceRepository,
	configVersionRepo *repository.ConfigurationVersionRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	statusService *vcs.GitHubStatusService,
	adoStatusService *vcs.AzureDevOpsStatusService,
	vcsRegistry *vcs.ProviderRegistry,
) error {
	// Skip if no status service is available at all
	if statusService == nil && adoStatusService == nil {
		return nil
	}

	// Get PR runs that need status check updates (speculative runs with active statuses)
	runs, err := runRepo.ListPRStatusRuns(ctx, 50)
	if err != nil {
		return fmt.Errorf("listing PR runs: %w", err)
	}

	if len(runs) == 0 {
		return nil
	}

	logger.Infof("[STATUS_CHECK] Found %d PR run(s) to check for status check updates", len(runs))

	var lookupErrors []error
	for i := range runs {
		if err := updatePRStatusCheck(ctx, &runs[i], runRepo, workspaceRepo, configVersionRepo, vcsConnectionRepo, statusService, adoStatusService, vcsRegistry); err != nil {
			lookupErrors = append(lookupErrors, err)
		}
		progress.Report(ctx)
	}

	return errors.Join(lookupErrors...)
}

// sync smoke test 1779753492

// routeRun stamps a waiting run with the pool it executes on and the setting that chose it
// (#1276, D3), and wakes that pool's launchers.
func routeRun(ctx context.Context, db *gorm.DB, rdb *redis.Client, run *models.Run) error {
	metrics := metricsFrom(ctx)
	pool, hosted, source, err := repository.RunPoolSource(db, run.WorkspaceID)
	if err != nil {
		metrics.routed("error")
		metrics.recordError("resolve_run_pool")
		return err
	}
	outcome := "unchanged"
	stored := ""
	if run.AgentPoolSource != nil {
		stored = *run.AgentPoolSource
	}
	if run.AgentPoolID == nil || *run.AgentPoolID != pool || stored != source {
		// The pool is compared again in the write: another orchestrator can have stored it since the read.
		res := db.Model(&models.Run{}).
			Where("id = ? AND runner_id IS NULL AND (agent_pool_id IS DISTINCT FROM ? OR agent_pool_source IS DISTINCT FROM ?)",
				run.ID, pool, repository.PoolSourceValue(source)).
			Updates(map[string]any{"agent_pool_id": pool, "agent_pool_source": repository.PoolSourceValue(source)})
		if res.Error != nil {
			metrics.routed("error")
			metrics.recordError("stamp_run_pool")
			return fmt.Errorf("stamping run %s with pool %s: %w", run.ID, pool, res.Error)
		}
		if res.RowsAffected == 0 {
			var held int64
			if err := db.Model(&models.Run{}).Where("id = ? AND runner_id IS NOT NULL", run.ID).Count(&held).Error; err != nil {
				metrics.routed("error")
				metrics.recordError("stamp_run_pool")
				return fmt.Errorf("reading whether a launcher holds run %s: %w", run.ID, err)
			}
			if held > 0 {
				outcome = "not_stamped"
			}
		} else {
			outcome = "stamped"
			metrics.observeRoutingQueue(run)
			logger.Infof("Run %s routed to pool %s (hosted %t)", run.ID, pool, hosted)
		}
	}
	metrics.routed(outcome)
	// A prepare item that waits follows its run's pool, also when the run had that pool already: the
	// item of a launcher that was lost comes back with the pool it was claimed on.
	if err := repository.NewPreparationRepository(db).MoveWaitingItem(ctx, run.ID, pool, source); err != nil {
		metrics.recordError("move_waiting_preparation")
		return err
	}
	if run.RunnerID == nil {
		wakeup.Publish(ctx, rdb, wakeup.KeyForPool(pool.String(), hosted))
	}
	return nil
}
