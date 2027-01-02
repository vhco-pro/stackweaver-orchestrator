// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package runner

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// MonitorService handles background tasks for runner management
type MonitorService struct {
	runnerRepo *repository.RunnerRepository
	// runRepo releases the state locks and revokes the job tokens of a lost launcher's work
	// (SetLostLauncherHandling); without them that work is only released, not settled.
	runRepo   *repository.RunRepository
	revoker   JobTokenRevoker
	interval  time.Duration
	threshold time.Duration
	stopCh    chan struct{}
	now       func() time.Time
	// Healthy observations continue during startup and recovery grace.
	healthySince time.Time
	lastHealthy  time.Time
	uncertain    bool
	// onlyRuns limits endAbandonedRuns to these runs. Tests set it, so that they end no run they did not
	// create in whatever database they use; nil is every run.
	onlyRuns []string
}

// JobTokenRevoker revokes every job token of a job (apikey.Service.RevokeJobTokens).
type JobTokenRevoker interface {
	RevokeJobTokens(kind models.JobType, jobID string) error
}

// SetLostLauncherHandling enables the lost-launcher outcome (#933, decision 16): the monitor then
// re-dispatches the plans and fails the applies and jobs of runners gone offline, releasing their
// state locks and revoking their job tokens.
func (s *MonitorService) SetLostLauncherHandling(runRepo *repository.RunRepository, revoker JobTokenRevoker) {
	s.runRepo, s.revoker = runRepo, revoker
}

// OfflineAfter is how long a runner may go without a heartbeat before it is marked offline, which
// settles its started work as lost (decision 16). It spans several heartbeats: the API holds one
// for up to handlers.DefaultLongPollMax (25 seconds), and after an answer with offers the launcher
// claims and places each before it polls again, so a live launcher's last heartbeat is routinely
// more than 25 seconds old. A threshold inside that gap marked live launchers lost under load,
// re-dispatching their plans as second attempts and failing their applies (#933, AC17).
const OfflineAfter = 90 * time.Second

// RecoveryGrace lets an existing launcher finish a stranded heartbeat and its longest retry.
const RecoveryGrace = OfflineAfter + time.Minute

// AbandonedAfter is how long a waiting run may have nobody to start it before it is ended. The API must
// have been up and healthy for as long: heartbeats arrive here, so after an outage every launcher looks
// gone, and its queued runs with it.
const AbandonedAfter = 30 * time.Minute

const abandonedMessage = "Run waited more than 30 minutes and could not start: no launcher of its pool was online, or its configuration never arrived"

const monitorBudget = 5 * time.Second

// NewMonitorService creates a new runner monitor service
func NewMonitorService(runnerRepo *repository.RunnerRepository) *MonitorService {
	now := time.Now()
	return &MonitorService{
		runnerRepo:   runnerRepo,
		interval:     30 * time.Second,
		threshold:    OfflineAfter,
		stopCh:       make(chan struct{}),
		now:          time.Now,
		healthySince: now,
		lastHealthy:  now,
	}
}

// Start begins the background monitoring loop
func (s *MonitorService) Start(ctx context.Context) {
	logger.Info("Starting runner monitor service")

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("Runner monitor service stopped (context cancelled)")
			return
		case <-s.stopCh:
			logger.Info("Runner monitor service stopped")
			return
		case <-ticker.C:
			s.markStaleRunners(ctx)
		}
	}
}

// Stop stops the monitoring loop
func (s *MonitorService) Stop() {
	close(s.stopCh)
}

// markStaleRunners observes database health before one bounded, atomic mutation cycle.
func (s *MonitorService) markStaleRunners(ctx context.Context) {
	started := s.now()
	if started.Sub(s.lastHealthy) > s.interval+monitorBudget {
		s.uncertain = true
	}
	healthCtx, cancel := context.WithTimeout(ctx, monitorBudget)
	err := s.runnerRepo.DB().WithContext(healthCtx).Exec("SELECT 1").Error
	err = errors.Join(err, s.budgetError(healthCtx, started))
	cancel()
	if err != nil {
		s.uncertain = true
		logger.Warnf("Observing runner monitor database health: %v", err)
		return
	}
	observed := s.now()
	if s.uncertain {
		s.healthySince, s.uncertain = observed, false
	}
	s.lastHealthy = observed
	if observed.Before(s.healthySince.Add(RecoveryGrace)) {
		return
	}
	cycleCtx, cancel := context.WithTimeout(ctx, monitorBudget)
	defer cancel()
	var marked, ansibleReservations, runReservations, workReservations int64
	var lost repository.LostLauncherOutcome
	err = s.runnerRepo.DB().WithContext(cycleCtx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL statement_timeout = '5s'").Error; err != nil {
			return err
		}
		cutoff := observed.Add(-s.threshold)
		runners, err := repository.NewRunnerRepository(tx).HoldingOrganizations(cutoff)
		if err != nil {
			return err
		}
		if err := s.budgetError(cycleCtx, observed); err != nil {
			return err
		}
		if marked, err = runners.MarkOfflineBefore(cutoff); err != nil {
			return err
		}
		if err := s.budgetError(cycleCtx, observed); err != nil {
			return err
		}
		if ansibleReservations, err = runners.ReleaseStaleAnsibleReservations(); err != nil {
			return err
		}
		if err := s.budgetError(cycleCtx, observed); err != nil {
			return err
		}
		if runReservations, err = runners.ReleaseStaleRunReservations(); err != nil {
			return err
		}
		if err := s.budgetError(cycleCtx, observed); err != nil {
			return err
		}
		if workReservations, err = runners.ReleaseStaleWorkItemReservations(); err != nil {
			return err
		}
		if err := s.budgetError(cycleCtx, observed); err != nil {
			return err
		}
		lost, err = s.settleLostWork(cycleCtx, tx, runners, observed)
		return errors.Join(err, s.budgetError(cycleCtx, observed))
	})
	if err != nil {
		s.uncertain = true
		logger.Warnf("Settling a runner monitor cycle: %v", err)
		return
	}
	// Committed: the runs that waited for a lost launcher's run, and the plans it gave back, may start.
	repository.NewRunRepository(s.runnerRepo.DB().WithContext(cycleCtx)).WakeWaitingRuns(lost.Workspaces()...)
	// Inventory syncs of lost launchers are settled one at a time, each under its inventory's sync
	// lock, after the offline marking above has committed (#1166, D1). An item a pass does not reach
	// stays running for its offline runner, so the next pass finds it again.
	recovered := s.recoverLostSyncs(cycleCtx, observed)
	if !observed.Before(s.healthySince.Add(AbandonedAfter)) {
		s.endAbandonedRuns(cycleCtx)
	}
	if marked > 0 {
		logger.Infof("Marked %d runner(s) as offline (no heartbeat for %v)", marked, s.threshold)
	}
	if ansibleReservations+runReservations+workReservations > 0 {
		logger.Infof("Released stranded reservations: %d Ansible job(s), %d run(s), %d work item(s)", ansibleReservations, runReservations, workReservations)
	}
	if len(lost.RedispatchedRuns)+len(lost.FailedRuns)+len(lost.FailedJobs)+len(lost.RedispatchedWorkItems)+recovered > 0 {
		logger.Infof("Lost launchers: %d plan(s), %d capture(s) and %d inventory sync(s) re-dispatched, %d apply(s) and %d job(s) ended",
			len(lost.RedispatchedRuns), len(lost.RedispatchedWorkItems), recovered, len(lost.FailedRuns), len(lost.FailedJobs))
	}
}

// endAbandonedRuns ends the waiting runs that nothing is going to start. One a launcher claims meanwhile
// is left alone.
func (s *MonitorService) endAbandonedRuns(ctx context.Context) {
	if s.runRepo == nil {
		return
	}
	runs := repository.NewRunRepository(s.runnerRepo.DB().WithContext(ctx))
	abandoned, err := runs.FindAbandonedRuns(AbandonedAfter)
	if err != nil {
		logger.Warnf("Finding abandoned runs: %v", err)
		return
	}
	for i := range abandoned {
		if s.onlyRuns != nil && !slices.Contains(s.onlyRuns, abandoned[i].ID) {
			continue
		}
		ended, err := runs.EndAbandoned(abandoned[i].ID, AbandonedAfter, abandonedMessage)
		if err != nil {
			logger.Warnf("Ending abandoned run %s: %v", abandoned[i].ID, err)
			return
		}
		if ended {
			logger.Infof("Ended abandoned run %s", abandoned[i].ID)
		}
	}
}

// recoverLostSyncs settles the running inventory syncs of lost launchers, each in its own transaction
// that takes the item's organization and its inventory's sync lock first, then the work item and the
// runner row, re-queues the item and revokes its job tokens (#1166, D1). An item whose organization or
// inventory is busy is left for the next cycle. It returns how many it settled.
func (s *MonitorService) recoverLostSyncs(ctx context.Context, started time.Time) int {
	if s.runRepo == nil || s.revoker == nil {
		return 0
	}
	ids, err := repository.NewRunnerRepository(s.runnerRepo.DB().WithContext(ctx)).LostInventorySyncs(nil)
	if err != nil {
		logger.Warnf("Listing the inventory syncs of lost launchers: %v", err)
		return 0
	}
	recovered := 0
	for _, id := range ids {
		if s.budgetError(ctx, started) != nil {
			break
		}
		err := s.runnerRepo.DB().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			runners := repository.NewRunnerRepository(tx)
			if held, err := runners.HoldWorkItemOrganization(id); err != nil || !held {
				return err
			}
			if held, err := ansible.TryLockWorkItemInventory(tx, id); err != nil || !held {
				return err
			}
			settled, err := runners.RecoverLostSync(id)
			if err != nil || !settled {
				return err
			}
			if transactional, ok := s.revoker.(interface {
				RevokeJobTokensInTransaction(*gorm.DB, models.JobType, string) error
			}); ok {
				if err := transactional.RevokeJobTokensInTransaction(tx, models.JobTypeWorkItem, id); err != nil {
					return fmt.Errorf("revoking the job tokens of lost sync %s: %w", id, err)
				}
			} else if err := s.revoker.RevokeJobTokens(models.JobTypeWorkItem, id); err != nil {
				return fmt.Errorf("revoking the job tokens of lost sync %s: %w", id, err)
			}
			recovered++
			return nil
		})
		if err != nil {
			logger.Warnf("Settling lost inventory sync %s: %v", id, err)
		}
	}
	return recovered
}

func (s *MonitorService) budgetError(ctx context.Context, started time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.now().Sub(started) >= monitorBudget {
		return context.DeadlineExceeded
	}
	return nil
}

// settleLostWork applies the lost-launcher outcome to started work (#933, decision 16, AC9): a
// plan re-dispatches as a new attempt, an apply and an Ansible job end with "runner lost", and the job
// tokens of each are revoked, which tells an executor that outlives its launcher to stop. A plan gives up
// its state lock. An apply that was given a job token keeps its workspace until its executor delivered the
// state it left or can no longer be at work, so the next run sees what it did.
func (s *MonitorService) settleLostWork(ctx context.Context, tx *gorm.DB, runners *repository.RunnerRepository, started time.Time) (repository.LostLauncherOutcome, error) {
	if s.runRepo == nil || s.revoker == nil {
		return repository.LostLauncherOutcome{}, nil
	}
	out, err := runners.ApplyLostLauncherOutcome()
	if err != nil {
		return out, err
	}
	if err := s.budgetError(ctx, started); err != nil {
		return out, err
	}
	revoke := s.revoker.RevokeJobTokens
	if transactional, ok := s.revoker.(interface {
		RevokeJobTokensInTransaction(*gorm.DB, models.JobType, string) error
	}); ok {
		revoke = func(kind models.JobType, jobID string) error {
			return transactional.RevokeJobTokensInTransaction(tx, kind, jobID)
		}
	}
	// An ended apply keeps its workspace until its stop is reported, which a lost launcher never does.
	if out.EndedRuns, err = runners.ReleaseLostHolds(nil); err != nil {
		return out, fmt.Errorf("releasing the state locks of lost ended applies: %w", err)
	}
	if err := s.budgetError(ctx, started); err != nil {
		return out, err
	}
	runRepo := repository.NewRunRepository(tx)
	for _, runs := range [][]repository.LostRun{out.RedispatchedRuns, out.FailedRuns} {
		for _, r := range runs {
			// A lost apply may still be at work, and keeps its workspace (repository.ReleaseLostHolds).
			if err := runRepo.ReleaseEndedStateLock(r.WorkspaceID, r.ID); err != nil {
				return out, fmt.Errorf("releasing the state lock of lost run %s: %w", r.ID, err)
			}
			if err := s.budgetError(ctx, started); err != nil {
				return out, err
			}
			if err := revoke(models.JobTypeTofuRun, r.ID); err != nil {
				return out, fmt.Errorf("revoking the job tokens of lost run %s: %w", r.ID, err)
			}
			if err := s.budgetError(ctx, started); err != nil {
				return out, err
			}
		}
	}
	for _, id := range out.FailedJobs {
		if err := revoke(models.JobTypeAnsibleJob, id.String()); err != nil {
			return out, fmt.Errorf("revoking the job tokens of lost job %s: %w", id, err)
		}
		if err := s.budgetError(ctx, started); err != nil {
			return out, err
		}
	}
	for _, id := range out.RedispatchedWorkItems {
		if err := revoke(models.JobTypeWorkItem, id); err != nil {
			return out, fmt.Errorf("revoking the job tokens of lost work item %s: %w", id, err)
		}
		if err := s.budgetError(ctx, started); err != nil {
			return out, err
		}
	}
	return out, nil
}
