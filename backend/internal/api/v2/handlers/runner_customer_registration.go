// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// errLauncherNameInOtherPool refuses a pool's token the name of a launcher outside that pool.
var errLauncherNameInOtherPool = errors.New("the launcher name belongs to another agent pool")

// launcherAliveFor is how long after its last heartbeat a launcher still holds its name. A launcher
// heartbeats every 25 seconds or less. One that crashed is replaced from another host after this
// time, before the monitor gives up its jobs (runner.OfflineAfter).
const launcherAliveFor = 45 * time.Second

// nameInUseError refuses the name of a launcher that is still there to a launcher on another host,
// which would take over its identity and end its jobs. A launcher that restarts on its own host is let
// in. Launchers that share a host and a name are not told apart.
type nameInUseError struct{ name, host string }

func (e nameInUseError) Error() string {
	return fmt.Sprintf("the launcher name %q is in use by a launcher on host %q; give each launcher its own RUNNER_NAME, or stop the other one first", e.name, e.host)
}

func refuseNameInUse(runner *models.Runner, host string, now time.Time) error {
	if runner.Status == models.RunnerStatusOffline || runner.LastHeartbeatAt == nil || now.Sub(*runner.LastHeartbeatAt) >= launcherAliveFor ||
		runner.Hostname == "" || host == "" || runner.Hostname == host {
		return nil
	}
	return nameInUseError{name: runner.Name, host: runner.Hostname}
}

var errJITRegistrationConsumed = errors.New("one-time launcher registration token consumed or expired")

var errRegistrationOrganizationGone = errors.New("the agent pool organization is unavailable")

func (h *RunnerAgentHandler) registerCustomerRunner(ctx context.Context, req RegisterRequest, pool *models.AgentPool, registrationKey *models.APIKey, boundPool *uuid.UUID, apiKeyUUID, userID uuid.UUID, clientIP string) (*models.Runner, string, bool, error) {
	if h.db == nil {
		return nil, "", false, errors.New("launcher registration storage is unavailable")
	}
	var runner models.Runner
	var raw string
	var created bool
	err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var org models.Organization
		if err := tx.Clauses(clause.Locking{Strength: "KEY SHARE"}).Select("id").
			Take(&org, "id = ?", pool.OrganizationID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return errRegistrationOrganizationGone
		} else if err != nil {
			return fmt.Errorf("locking the registration organization: %w", err)
		}
		keys := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil)
		if registrationKey != nil && registrationKey.IsJITToken {
			used, err := keys.UseJITToken(registrationKey.ID)
			if err != nil {
				return fmt.Errorf("consuming launcher registration token: %w", err)
			}
			if !used {
				return errJITRegistrationConsumed
			}
		}

		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&runner,
			"organization_id = ? AND name = ?", pool.OrganizationID, req.Name).Error
		created = errors.Is(err, gorm.ErrRecordNotFound)
		if err != nil && !created {
			return err
		}
		// A token bound to one pool acts on that pool's launchers alone. An organization key may
		// move a launcher between the pools it can register into.
		if !created && boundPool != nil && (runner.AgentPoolID == nil || *runner.AgentPoolID != *boundPool) {
			return errLauncherNameInOtherPool
		}
		now := time.Now()
		if !created {
			if err := refuseNameInUse(&runner, req.Hostname, now); err != nil {
				return err
			}
		}
		poolID := pool.ID
		if created {
			runnerType := runnerTypeFor(req.Engines, req.TofuVersion, req.AnsibleVersion)
			maxJobs := max(req.MaxConcurrentJobs, 1)
			runner = models.Runner{
				OrganizationID:         &pool.OrganizationID,
				AgentPoolID:            &poolID,
				Name:                   req.Name,
				RunnerType:             runnerType,
				Status:                 models.RunnerStatusOnline,
				Hostname:               req.Hostname,
				IPAddress:              clientIP,
				OSType:                 req.OSType,
				OSVersion:              req.OSVersion,
				AgentVersion:           req.AgentVersion,
				TofuVersion:            req.TofuVersion,
				AnsibleVersion:         req.AnsibleVersion,
				AvailableCollections:   models.RunnerCollections(req.AvailableCollections),
				MaxConcurrentJobs:      maxJobs,
				Labels:                 models.RunnerLabels(req.Labels),
				Capabilities:           models.RunnerLabels(req.Capabilities),
				Driver:                 req.Driver,
				NetworkMode:            req.NetworkMode,
				LastHeartbeatAt:        &now,
				RegisteredAt:           now,
				RegisteredWithAPIKeyID: &apiKeyUUID,
			}
			applyLauncherSettings(&runner, req)
			if err := tx.Create(&runner).Error; err != nil {
				return err
			}
		} else {
			runner.Status = models.RunnerStatusOnline
			runner.SettleAfter = nil // a deregistration's grace ends with the launcher's return
			runner.AgentPoolID = &poolID
			runner.IPAddress = clientIP
			if req.Hostname != "" {
				runner.Hostname = req.Hostname
			}
			runner.LastHeartbeatAt = &now
			if req.TofuVersion != "" {
				runner.TofuVersion = req.TofuVersion
			}
			if req.AnsibleVersion != "" {
				runner.AnsibleVersion = req.AnsibleVersion
			}
			// Refresh the engine routing from the new launcher's reported capabilities.
			runner.RunnerType = runnerTypeFor(req.Engines, req.TofuVersion, req.AnsibleVersion)
			// The capabilities are the binary's, so a re-registration replaces them.
			runner.Capabilities = models.RunnerLabels(req.Capabilities)
			runner.Driver, runner.NetworkMode = req.Driver, req.NetworkMode
			applyLauncherSettings(&runner, req)
			// A new launcher process under the name is not draining (D11).
			runner.DrainRequestedAt = nil
			runner.RegisteredWithAPIKeyID = &apiKeyUUID
			if err := repository.NewRunnerRepository(tx).Update(&runner); err != nil {
				return err
			}
		}

		if err := keys.DeleteAPIKeysForRunner(runner.ID); err != nil {
			return err
		}
		issuerKey, secret, err := keys.CreateRunnerToken(userID, runner.ID, pool.OrganizationID, pool.ID, "runner-"+runner.Name)
		if err != nil {
			return err
		}
		runner.RunnerAPIKeyID = &issuerKey.ID
		raw = secret
		return tx.Model(&runner).UpdateColumn("runner_api_key_id", issuerKey.ID).Error
	})
	if err != nil {
		return nil, "", false, err
	}
	return &runner, raw, created, nil
}
