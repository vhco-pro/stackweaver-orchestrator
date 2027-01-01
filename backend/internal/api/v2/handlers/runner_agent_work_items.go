// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/response"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/wakeup"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// The runner control plane of work items (#933, D2, decision 18): a sync is offered, claimed,
// given a job token, fed its artifacts, streams output and completes like a run or a job. Its id
// carries the wi- prefix, which is how every runner route tells it from a run and a job.

// SetWorkItems wires the work items' runtime; without it no work item is offered.
func (h *RunnerAgentHandler) SetWorkItems(rt *ansible.WorkItemRuntime) { h.workItems = rt }

// isWorkItem reports whether a runner route's job id names a work item.
func isWorkItem(id string) bool { return strings.HasPrefix(id, runnercontract.WorkItemPrefix) }

// loadWorkItem reads the work item a runner route names, answering the request when it cannot.
func (h *RunnerAgentHandler) loadWorkItem(c *gin.Context, id string) (*models.WorkItem, bool) {
	if h.workItems == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Work item not found")
		return nil, false
	}
	item, err := h.workItems.Items().WithContext(c.Request.Context()).GetByID(id)
	if err != nil {
		writeRunnerJobReadError(c, err)
		return nil, false
	}
	return item, true
}

// authorizeRunnerForWorkItem binds a work item to the calling runner as authorizeRunnerForRun
// binds a run: its organization and pool, its reservation, and a job token's job and attempt.
func (h *RunnerAgentHandler) authorizeRunnerForWorkItem(c *gin.Context, item *models.WorkItem, requireAssigned bool) bool {
	runner, ok := callingRunner(c)
	if !ok {
		writeRunnerForbidden(c, "launcher identity required")
		return false
	}
	if !h.authorizePool(c, runner, item.OrganizationID, item.AgentPoolID, item.RunnerID, "work item") {
		return false
	}
	if item.RunnerID != nil && *item.RunnerID != runner.ID {
		writeRunnerForbidden(c, "work item is reserved by a different launcher")
		return false
	}
	if requireAssigned && (item.RunnerID == nil || *item.RunnerID != runner.ID) {
		writeRunnerForbidden(c, "work item is not reserved by this launcher")
		return false
	}
	if p, ok := callingJob(c); ok {
		return authorizeJobPrincipal(c, p, models.JobTypeWorkItem, item.ID, item.RunnerID, item.Attempt, item.Finished())
	}
	return true
}

// workItemOffer is the offer of one work item.
func workItemOffer(item *models.WorkItem) PendingJob {
	offer := PendingJob{JobID: item.ID, JobType: runnercontract.JobTypeWorkItem, RunType: item.Kind}
	if item.Kind == models.WorkItemConfigurationPrepare {
		offer.Engine = runnercontract.EngineTofu
	}
	return offer
}

// offersWorkItems reports whether a runner is offered work items: it declared it runs them.
func (h *RunnerAgentHandler) offersWorkItems(runner *models.Runner) bool {
	return h.workItems != nil && runner.HasCapability(runnercontract.CapabilityWorkItems)
}

// getWorkItemArtifacts serves a work item's artifacts to the executor holding its job token. Every
// outcome of preparing them is decided by the final authorization (#1262, D3): a deleted organization
// or a claim that no longer holds the item is refused there, and an invalid input settles the item
// inside it before the coded terminal answer (D4).
func (h *RunnerAgentHandler) getWorkItemArtifacts(c *gin.Context, id string) {
	item, ok := h.loadWorkItem(c, id)
	if !ok || !h.authorizeRunnerForWorkItem(c, item, true) {
		return
	}
	if item.Finished() {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the work item has finished")
		return
	}
	if item.Kind == models.WorkItemRepositoryComparison {
		runner, ok := callingRunner(c)
		if !ok || !runner.IsHosted() {
			writeRunnerForbidden(c, "comparison captures require hosted capacity")
			return
		}
	}
	ctx := c.Request.Context()
	gate := handoutGate{blobs: runnerCan(c, runnercontract.CapabilityBlob)}
	art, prepErr := h.workItemArtifacts(ctx, item, &gate)
	if art != nil {
		art.Mirror = h.jobMirror()
		if item.Kind == models.WorkItemConfigurationPrepare && art.Mirror != nil {
			// A Galaxy server is of no use to the command, and the deployment's list is not its business (D4).
			art.Mirror.GalaxyServers = nil
		}
	}
	// A missing required source or invalid configuration ends this work item.
	settle := prepErr != nil && (errors.Is(prepErr, ansible.ErrInvalidInput) || errors.Is(prepErr, gorm.ErrRecordNotFound) || errors.Is(prepErr, repository.ErrVCSConnectionUnavailable))
	var refusal string
	if errors.Is(prepErr, repository.ErrVCSConnectionUnavailable) {
		refusal = repository.ErrVCSConnectionUnavailable.Error()
	} else if settle {
		refusal = prepErr.Error()
	}
	var workspaceID string
	notAwaited := false
	authorized := h.finalizeHandout(c, item.OrganizationID, func(tx *gorm.DB) bool {
		if gate.comparison != nil {
			if err := lockComparisonConnection(tx, item, gate.comparison); errors.Is(err, gorm.ErrRecordNotFound) {
				refusal = comparisonHandoutRefusal
			} else if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return false
			}
		}
		// A refusal settles the item here, so the inventory's sync lock comes before the work item
		// (#1166, D1).
		if err := ansible.LockWorkItemInventory(tx, item.ID); err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return false
		}
		// So does the workspace guard of a configuration.
		if _, err := ansible.LockWorkItemWorkspace(tx, item.ID); err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return false
		}

		if item.Kind == models.WorkItemConfigurationSnapshot && item.RunID != nil {
			if err := authorizeCaptureSource(tx, item, gate.captureVersion); err != nil {
				switch {
				case errors.Is(err, repository.ErrCaptureLinkChanged):
					refusal = models.RunErrorCaptureLinkChanged
				case errors.Is(err, repository.ErrVCSConnectionUnavailable):
					refusal = repository.ErrVCSConnectionUnavailable.Error()
				case !errors.Is(err, gorm.ErrRecordNotFound):
					jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
					return false
				default:
					refusal = "the run's configuration is unavailable"
				}
			}
		}

		if refusal == "" && prepErr == nil && gate.lookupConnection != nil {
			err := repository.LockVCSConnectionForReference(tx, gate.connectionID)
			if err == nil {
				_, err = gate.lookupConnection(repository.NewOrganizationScope(tx))
			}
			if errors.Is(err, gorm.ErrRecordNotFound) {
				refusal = repository.ErrVCSConnectionUnavailable.Error()
			} else if err != nil {
				jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
				return false
			}
		}
		return lockHeldWorkItem(c, tx, item)
	}, func(tx *gorm.DB) error {
		if refusal == "" && prepErr == nil && gate.fileSyncSource != nil {
			// The inventory still has the source the clone inputs were built from, on a connection
			// that still exists. A source edit or a connection delete that cancels the sync locks it
			// first, so it waits for this transaction; one that canceled nothing (a delete overlapping
			// a concurrent attach, #1113 D2) is refused here (R-53 F-01).
			if err := sourceStillCurrent(tx, gate.fileSyncSource); err != nil {
				if !errors.Is(err, ansible.ErrInvalidInput) {
					return err
				}
				refusal = err.Error()
			}
		}
		if refusal == "" && prepErr == nil && gate.trackedClone != nil {
			link := gate.trackedClone
			var binding struct{ ID uuid.UUID }
			query := tx.Model(link.resource).Select("id").Clauses(clause.Locking{Strength: "SHARE"}).
				Where("id = ? AND vcs_connection_id = ? AND vcs_repository_id IS NOT DISTINCT FROM ?", link.id, gate.trackedConnection, link.repositoryID)
			if item.HasModuleCaptureRepositoryName() {
				query = query.Where("vcs_repository = ?", link.configuredName)
			}
			err := query.Take(&binding).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				refusal = workItemRepositoryChanged
			} else if err != nil {
				return fmt.Errorf("checking the repository of work item %s: %w", item.ID, err)
			}
		}
		if refusal == "" && prepErr == nil && gate.comparison != nil {
			current, err := repository.NewVCSPollRepository(tx).Comparisons().LoadComparisonCapture(ctx, item, true)
			if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && *current != *gate.comparison) {
				refusal = comparisonHandoutRefusal
			} else if err != nil {
				return fmt.Errorf("checking the comparison capture: %w", err)
			}
		}
		if refusal == "" && prepErr == nil && gate.storedRefusal != "" {
			// The organization row is locked: the setting read here is the one this handout is
			// authorized against (#1262, D3).
			var org models.Organization
			if err := tx.Select("id", "allow_stored_vcs_credentials_on_agent_pools").First(&org, "id = ?", item.OrganizationID).Error; err != nil {
				return fmt.Errorf("loading organization %s: %w", item.OrganizationID, err)
			}
			if !org.AllowStoredVCSCredentialsOnAgentPools {
				refusal = gate.storedRefusal
			}
		}
		if refusal == "" && prepErr == nil && gate.submoduleSource != "" {
			if err := recordSubmoduleSource(tx, item, gate.submoduleSource); errors.Is(err, ansible.ErrInvalidInput) {
				refusal = err.Error()
			} else if err != nil {
				return err
			}
		}
		// A prepare item is handed out only while its run waits for it (D6). The run keeps its
		// status, so nothing is settled here.
		if refusal == "" && item.Kind == models.WorkItemConfigurationPrepare {
			if err := stillAwaited(ctx, tx, item); errors.Is(err, repository.ErrPreparationNotAwaited) {
				notAwaited = true
			} else if err != nil {
				return err
			}
		}
		if refusal == "" {
			return nil
		}
		finished, err := ansible.NewWorkItemRuntime(tx, nil, nil).FinishedContext(ctx, item, models.WorkItemStatusFailed, refusal, nil)
		if err != nil {
			return fmt.Errorf("failing work item %s: %w", item.ID, err)
		}
		if finished {
			if err := apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil).RevokeJobAttemptTokens(models.JobTypeWorkItem, item.ID, max(item.Attempt, 1)); err != nil {
				return fmt.Errorf("revoking the job tokens of work item %s: %w", item.ID, err)
			}
			if item.RunID != nil {
				if err := tx.Model(&models.Run{}).Where("id = ?", *item.RunID).Pluck("workspace_id", &workspaceID).Error; err != nil {
					return fmt.Errorf("reading the workspace of work item %s: %w", item.ID, err)
				}
			}
		}
		return nil
	})
	if !authorized {
		if refusal != "" {
			logger.Warnf("work item %s: the refusal %q was not settled", item.ID, refusal)
		}
		return
	}
	switch {
	case refusal != "":
		if workspaceID != "" {
			repository.NewRunRepository(h.db.WithContext(ctx)).WakeWaitingRuns(workspaceID)
		}
		writeHandoutTerminal(c, refusal)
	case notAwaited:
		writeHandoutTerminal(c, repository.ErrPreparationNotAwaited.Error())
	case errors.Is(prepErr, ansible.ErrSnapshotBusy):
		// Retryable: the executor retries a 503 (#1166, D1).
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Service Unavailable")
	case errors.Is(prepErr, errProviderUnanswered):
		// Retryable as well. The detail is what the sync ends with when the retries run out.
		logger.Warnf("work item %s: %v", item.ID, prepErr)
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", providerUnanswered)
	case prepErr != nil:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	default:
		c.JSON(http.StatusOK, art)
	}
}

// handoutGate is what preparation tells the final authorization about the credential it produced.
type handoutGate struct {
	// A provider request can overlap a scope edit. Recheck under the connection's row lock
	// at the final authorization, after the provider has answered.
	connectionID     uuid.UUID
	lookupConnection func(*repository.OrganizationScope) (*models.VCSConnection, error)
	comparison       *repository.ComparisonCapture
	// storedRefusal is set when the response carries a stored VCS credential for a non-hosted pool:
	// the refusal to give if the setting is off when the handout is authorized.
	storedRefusal string
	// fileSyncSource is the inventory row a file sync's clone inputs were built from, which the final
	// authorization confirms is still the inventory's source.
	fileSyncSource *models.AnsibleInventory
	// captureVersion is the version that supplied the clone's commit and repository.
	captureVersion *models.ConfigurationVersion
	// The module or playbook binding that must still hold when clone inputs leave the API.
	trackedClone      *cloneRepositoryBinding
	trackedConnection uuid.UUID
	// blobs says that the executor fetches a large artifact through the blob route.
	blobs bool
	// submoduleSource is what WorkItem.SubmoduleSource must be for this handout, or becomes with the
	// attempt's first one. It is empty for a kind that never clones submodules.
	submoduleSource string
}

// lockHeldWorkItem locks the work item FOR UPDATE in tx and refuses with the coded terminal answer
// unless the claim the request was authorized for still holds it: unfinished, running, reserved by
// the same runner, in the same attempt (#1262, D3; the locked form of stillHeld). FOR UPDATE, not
// FOR SHARE: a refusal settles the item in the same transaction, and two requests that each held a
// shared lock would deadlock upgrading it (R-1 implementation F-03).
func lockHeldWorkItem(c *gin.Context, tx *gorm.DB, item *models.WorkItem) bool {
	var current models.WorkItem
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "id = ?", item.ID).Error; err != nil {
		writeRunnerJobReadError(c, err)
		return false
	}
	if current.Finished() {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the work item has finished")
		return false
	}
	sameRunner := current.RunnerID != nil && item.RunnerID != nil && *current.RunnerID == *item.RunnerID
	if current.Status != models.WorkItemStatusRunning || !sameRunner || max(current.Attempt, 1) != max(item.Attempt, 1) {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the work item is no longer held by this attempt")
		return false
	}
	return true
}

// sourceStillCurrent refuses a file sync's handout with ansible.ErrInvalidInput unless the inventory
// still has the connection, repository, branch, path and credential read as inv, the credential is still
// approved for the same repository, and that connection still exists.
func sourceStillCurrent(tx *gorm.DB, inv *models.AnsibleInventory) error {
	var n int64
	err := tx.Model(&models.AnsibleInventory{}).
		Joins("JOIN vcs_connections ON vcs_connections.id = ansible_inventories.vcs_connection_id").
		Where("ansible_inventories.id = ? AND ansible_inventories.vcs_connection_id = ? AND ansible_inventories.vcs_repository = ? AND ansible_inventories.vcs_repository_id IS NOT DISTINCT FROM ? AND ansible_inventories.vcs_branch = ? AND ansible_inventories.inventory_path = ? AND ansible_inventories.credential_id IS NOT DISTINCT FROM ? AND ansible_inventories.credential_repository_id = ?",
			inv.ID, *inv.VCSConnectionID, inv.VCSRepository, inv.VCSRepositoryID, inv.VCSBranch, inv.InventoryPath, inv.CredentialID, inv.CredentialRepositoryID).
		Count(&n).Error
	if err != nil {
		return fmt.Errorf("reading the source of inventory %s: %w", inv.ID, err)
	}
	if n == 0 {
		return fmt.Errorf("the inventory's sync source or its VCS connection changed: %w", ansible.ErrInvalidInput)
	}
	return nil
}

// stillHeld reads the work item again and refuses it with ansible.ErrInvalidInput unless the claim
// the request was authorized for still holds it: running, reserved by the same runner, in the same
// attempt. A canceled sync is refused with its reason, a requeued or reclaimed one as no longer held.
func (h *RunnerAgentHandler) stillHeld(ctx context.Context, item *models.WorkItem) error {
	current, err := h.workItems.WithContext(ctx).Items().GetByID(item.ID)
	if err != nil {
		return fmt.Errorf("reading work item %s: %w", item.ID, err)
	}
	return heldBy(current, item)
}

// heldBy reports whether current, the work item as read now, is still held by the attempt item was
// authorized for: running, claimed by the same launcher, in the same attempt.
func heldBy(current, item *models.WorkItem) error {
	if current.Finished() {
		return fmt.Errorf("%s: %w", current.ErrorMessage, ansible.ErrInvalidInput)
	}
	sameRunner := current.RunnerID != nil && item.RunnerID != nil && *current.RunnerID == *item.RunnerID
	if current.Status != models.WorkItemStatusRunning || !sameRunner || max(current.Attempt, 1) != max(item.Attempt, 1) {
		return fmt.Errorf("the work item is no longer held by this attempt: %w", ansible.ErrInvalidInput)
	}
	return nil
}

// workItemArtifacts builds what the sync executor needs for a work item.
func (h *RunnerAgentHandler) workItemArtifacts(ctx context.Context, item *models.WorkItem, gate *handoutGate) (*runnercontract.WorkItemArtifacts, error) {
	// The sync and the identity tokens it is given run under at most the operator's current maximum.
	item.TimeoutSeconds = settings.SyncTimeoutLimits(os.Getenv).Stored(item.TimeoutSeconds)
	art := &runnercontract.WorkItemArtifacts{
		ContractVersion: runnercontract.Version, JobID: item.ID, Kind: item.Kind, TimeoutSeconds: item.TimeoutSeconds,
	}
	switch item.Kind {
	case models.WorkItemRepositoryComparison:
		if err := h.comparisonArtifacts(ctx, item, gate, art); err != nil {
			return nil, err
		}
	case models.WorkItemPlaybookSnapshot:
		playbook, err := h.playbookRepo.GetByID(*item.PlaybookID)
		if err != nil {
			return nil, fmt.Errorf("loading playbook: %w", err)
		}
		if playbook.VCSConnectionID == nil || playbook.VCSRepository == "" {
			return nil, fmt.Errorf("playbook has no VCS connection configured: %w", ansible.ErrInvalidInput)
		}
		if item.PlaybookSnapshotSource != playbook.SnapshotSource() {
			return nil, fmt.Errorf("the playbook source changed after the capture was requested: %w", ansible.ErrInvalidInput)
		}
		source := playbookSource(playbook)
		clone, err := h.cloneSourceFor(ctx, item, gate, source.connection, source.repository, source.branch, &cloneRepositoryBinding{
			resource: &models.AnsiblePlaybook{}, id: playbook.ID, repositoryID: playbook.VCSRepositoryID, current: playbook.VCSRepositoryCurrent,
		})
		if err != nil {
			return nil, fmt.Errorf("preparing the clone of the playbook's repository: %w", err)
		}
		withSubmodules(clone, item, gate, source, true)
		art.Clone, art.PlaybookPath = clone, playbook.PlaybookPath
	case models.WorkItemInventoryFileSync:
		// One statement: the scope check and the clone inputs come from the same row, so a move
		// that commits after this read never sends the destination's repository to a pool validated
		// for the old project (#1113, D2).
		// The attempt is checked under a share lock on the work item in the transaction that reads
		// the inventory, so a canceled attempt reads none of its inputs (#1166, D1).
		var inventory models.AnsibleInventory
		if err := h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var current models.WorkItem
			if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).First(&current, "id = ?", item.ID).Error; err != nil {
				return fmt.Errorf("reading work item %s: %w", item.ID, err)
			}
			if err := heldBy(&current, item); err != nil {
				return err
			}
			if err := tx.Select("id", "organization_id", "project_id", "vcs_connection_id", "vcs_repository", "vcs_repository_id", "vcs_repository_current", "vcs_branch", "inventory_path", "credential_id", "credential_repository_id").
				First(&inventory, "id = ?", *item.InventoryID).Error; err != nil {
				return fmt.Errorf("loading inventory: %w", err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if inventory.VCSConnectionID == nil || inventory.VCSRepository == "" || inventory.InventoryPath == "" {
			return nil, fmt.Errorf("inventory has no VCS connection configured: %w", ansible.ErrInvalidInput)
		}
		if err := validatedInventoryScope(item, &inventory); err != nil {
			return nil, err
		}
		// An edit of the inventory's source, or the removal of its connection, cancels its syncs, and
		// the lost-launcher monitor requeues a sync whose launcher went away. The work item is read
		// again after the row above, so a sync canceled before that read gets none of the new source's
		// inputs, and last after every other read and the token fetch, with no lock held meanwhile, so
		// clone inputs leave only while the claim this request was authorized for still holds it.
		if err := h.stillHeld(ctx, item); err != nil {
			return nil, err
		}
		credential, err := h.fileSyncCredential(ctx, item, &inventory)
		if err != nil {
			return nil, err
		}
		art.Inventory = credential
		clone, err := h.fileSyncCloneSource(ctx, item, &inventory, gate)
		if err != nil {
			return nil, err
		}
		withSubmodules(clone, item, gate, inventorySource(&inventory), true)
		art.Clone, art.InventoryPath = clone, inventory.InventoryPath
		// A sync with a credential is given no subscription but the one its credential names.
		if credential == nil {
			// The executor reads the file, so it decides whether the sync runs as the binding.
			art.AzureBindingSubscriptionID = item.Placement.AzureSubscription(item.Attempt)
			if art.AzureSubscriptionID, err = h.orgAzureSubscription(item.OrganizationID); err != nil {
				return nil, fmt.Errorf("loading the organization's Azure subscription: %w", err)
			}
		}
		if err := h.stillHeld(ctx, item); err != nil {
			return nil, err
		}
		// The final authorization confirms this source under the work item's lock.
		gate.fileSyncSource = &inventory
	case models.WorkItemConfigurationSnapshot:
		if item.RunID == nil {
			return nil, fmt.Errorf("the work item names no run: %w", ansible.ErrInvalidInput)
		}
		var run models.Run
		if err := h.db.WithContext(ctx).Preload("Workspace").First(&run, "id = ?", *item.RunID).Error; err != nil {
			return nil, fmt.Errorf("loading run: %w", err)
		}
		ws := run.Workspace
		cv, err := captureVersion(h.db.WithContext(ctx), &run)
		if err != nil {
			return nil, err
		}
		if !captureLinkMatches(cv, &ws) {
			return nil, repository.ErrCaptureLinkChanged
		}
		gate.captureVersion = cv
		source := workspaceSource(&ws)
		clone, err := h.cloneSourceFor(ctx, item, gate, source.connection, source.repository, source.branch, &cloneRepositoryBinding{
			resource: &models.Workspace{}, id: ws.ID, repositoryID: ws.VCSRepositoryID, current: ws.VCSRepositoryCurrent,
		})
		if err != nil {
			return nil, fmt.Errorf("preparing the clone of the workspace's repository: %w", err)
		}
		clone.Commit, clone.FetchRef = cv.CommitHash, cv.FetchRef
		if chosen := cv.PreparationSettings; chosen != nil {
			directory := strings.TrimPrefix(path.Clean("/"+chosen.Directory), "/")
			art.PreparationDirectory = &directory
		}
		withSubmodules(clone, item, gate, source, capturesSubmodules(cv, &ws))
		art.Clone = clone
	case models.WorkItemModuleTagSnapshot:
		if item.ModuleID == nil || item.RequestedRef == "" {
			return nil, fmt.Errorf("the work item names no module tag: %w", ansible.ErrInvalidInput)
		}
		var module models.Module
		if err := h.db.WithContext(ctx).First(&module, "id = ?", *item.ModuleID).Error; err != nil {
			return nil, fmt.Errorf("loading module: %w", err)
		}
		if module.OrganizationID != item.OrganizationID {
			return nil, fmt.Errorf("the module is outside the work item's organization: %w", ansible.ErrInvalidInput)
		}
		if module.VCSConnectionID == nil || module.VCSRepository == "" {
			return nil, fmt.Errorf("the module has no VCS connection configured: %w", ansible.ErrInvalidInput)
		}
		// The module's own connection, resolved within its organization, at the tag (#938).
		clone, err := h.cloneSourceFor(ctx, item, gate, func(scope *repository.OrganizationScope) (*models.VCSConnection, error) {
			return scope.VCSConnection(*module.VCSConnectionID, module.OrganizationID)
		}, module.VCSRepository, item.RequestedRef, &cloneRepositoryBinding{
			resource: &models.Module{}, id: module.ID, repositoryID: module.VCSRepositoryID, current: module.VCSRepositoryCurrent,
		})
		if err != nil {
			return nil, err
		}
		// A guarded Generic Git source can explicitly use a public repository. Cloud
		// connections still require the credential their provider supplies (AUD-130).
		if clone.CheckAddress {
			if item.RequestedCommit == "" {
				return nil, fmt.Errorf("the work item names no observed commit: %w", ansible.ErrInvalidInput)
			}
			clone.Commit, clone.FetchRef = item.RequestedCommit, "refs/tags/"+item.RequestedRef
		}
		if !clone.CheckAddress && clone.Token == "" && clone.SSHPrivateKey == "" {
			return nil, fmt.Errorf("the module's VCS connection could not mint a token: %w", ansible.ErrInvalidInput)
		}
		art.Clone = clone
	case models.WorkItemConstructedRebuild, models.WorkItemDynamicSourceSync:
		// The attempt is checked under a share lock on the work item, and the inputs are read as one
		// committed state in the same transaction, so a canceled attempt reads none (#1166, D1).
		cmd, err := h.workItems.CommandSnapshot(ctx, item)
		if err != nil {
			return nil, err
		}
		art.Inventory = cmd
	case models.WorkItemConfigurationPrepare:
		if err := h.preparationArtifacts(ctx, item, gate, art); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("work item kind %q is not served by this API: %w", item.Kind, ansible.ErrInvalidInput)
	}
	return art, nil
}

// validatedInventoryScope checks that the attempt holds an identity decision and that the inventory
// is still in the project that decision validated (#1113, D2, D3). An attempt with no decision, as
// for an executor token minted before decisions were recorded, gets no clone inputs.
func validatedInventoryScope(item *models.WorkItem, inv *models.AnsibleInventory) error {
	attempt := item.Attempt
	if attempt == 0 {
		attempt = 1
	}
	decided := item.Placement.Identity
	if item.Placement.IdentityAttempt != attempt || decided == nil || decided.Scope == nil {
		return fmt.Errorf("no validated inventory scope for this attempt: %w", ansible.ErrInvalidInput)
	}
	want, got := decided.Scope.ProjectID, inv.ProjectID
	if (want == nil) != (got == nil) || (want != nil && *want != *got) {
		return fmt.Errorf("the inventory moved to another project after this attempt's first token: %w", ansible.ErrInvalidInput)
	}
	return nil
}

// fileSyncCloneSource resolves a file sync's clone (#1113, D2, owner decision Q13) through
// cloneSource, with the inventory's connection resolved within the inventory's organization.
func (h *RunnerAgentHandler) fileSyncCloneSource(ctx context.Context, item *models.WorkItem, inv *models.AnsibleInventory, gate *handoutGate) (*runnercontract.CloneSource, error) {
	if h.vcsRegistry == nil {
		return nil, fmt.Errorf("VCS providers are not configured: %w", ansible.ErrInvalidInput)
	}
	conn, err := h.resolveCloneConnection(ctx, gate, inventorySource(inv).connection)
	if err != nil {
		return nil, err
	}
	repo, err := h.confirmCloneRepository(ctx, item, conn, inv.VCSRepository, &cloneRepositoryBinding{
		resource: &models.AnsibleInventory{}, id: inv.ID, repositoryID: inv.VCSRepositoryID, current: inv.VCSRepositoryCurrent,
	})
	if err != nil {
		return nil, err
	}
	clone, err := h.cloneSource(ctx, item, gate, conn, repo, inv.VCSBranch)
	if inv.CredentialID == nil {
		return clone, err
	}
	// A GitHub App is asked for its token first, so its answer is the lookup's.
	switch {
	case errors.Is(err, vcs.ErrRepositoryTokenRefused):
		return nil, approvedRepositoryUnreadable(inv, err)
	case errors.Is(err, errCloneToken):
		return nil, fmt.Errorf("%w: %w", errProviderUnanswered, err)
	case err != nil:
		return nil, err
	}
	if clone.Commit, err = h.approvedCommit(ctx, conn, inv, repo, clone.Branch); err != nil {
		return nil, err
	}
	// A lookup may have refreshed a token that the clone inputs were built before, so the clone gets the
	// one the lookups worked with. A GitHub App's is of the repository alone and stays.
	if conn.UsesStoredCloneCredential() && conn.Provider != models.VCSProviderGit {
		clone.Token, err = h.vcsRegistry.StoredToken(conn)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errProviderUnanswered, err)
		}
	}
	// The full name, for the fetch of a commit the branch has moved past: a tag may share the short one.
	clone.FetchRef = "refs/heads/" + clone.Branch
	return clone, nil
}

// RepositoryIdentifier looks up which repository a name stands for, and where a branch of the repository
// with an identifier is; the VCS provider registry is one.
type RepositoryIdentifier interface {
	RepositoryID(ctx context.Context, conn *models.VCSConnection, repoPath string) (string, error)
	BranchHead(ctx context.Context, conn *models.VCSConnection, repositoryID, branch string) (string, error)
}

// SetRepositoryIdentifier replaces the lookup a file sync with a credential uses (tests).
func (h *RunnerAgentHandler) SetRepositoryIdentifier(r RepositoryIdentifier) { h.repositoryIDs = r }

// errCloneToken marks a clone token that could not be fetched and was not refused.
var errCloneToken = errors.New("fetching the clone token")

// errProviderUnanswered marks a lookup that a retry may get an answer to.
var errProviderUnanswered = errors.New("the VCS provider did not answer")

// providerUnanswered is what the executor is told meanwhile, and what the sync ends with when its
// retries run out.
const providerUnanswered = "The VCS provider did not answer when the sync checked the repository that the inventory's credential is approved for. Request a sync again when the provider is available."

// approvedCommit is the commit a file sync with a credential is held to: the head of the branch in the
// repository the credential was approved for. The executor gives the credential to the plugin only with
// that commit checked out, so it does not matter what the repository's name leads to by then.
//
// The name is checked against the stored identifier first, and the branch is then read through that
// identifier, so the commit is the approved repository's also when the name changes hands between the two.
//
// A definitive answer, that the repository or the branch cannot be read or is another one, is
// ansible.ErrInvalidInput and ends the sync. Any other failure is errProviderUnanswered and leaves the
// sync for a retry.
func (h *RunnerAgentHandler) approvedCommit(ctx context.Context, conn *models.VCSConnection, inv *models.AnsibleInventory, repo, branch string) (string, error) {
	var lookup RepositoryIdentifier = h.vcsRegistry
	if h.repositoryIDs != nil {
		lookup = h.repositoryIDs
	}
	id, err := lookup.RepositoryID(ctx, conn, repo)
	switch {
	case errors.Is(err, vcs.ErrSignInRefused):
		return "", reconnectRequired(conn, err)
	case definitive(err):
		return "", approvedRepositoryUnreadable(inv, err)
	case err != nil:
		return "", fmt.Errorf("checking the repository of inventory %s: %w: %w", inv.ID, errProviderUnanswered, err)
	case inv.CredentialRepositoryID == "" || id != inv.CredentialRepositoryID:
		return "", userRefusal{text: fmt.Sprintf("the inventory's credential was not approved for the repository that %s names now; remove the credential from the inventory and select it again to approve it", inv.VCSRepository), cause: ansible.ErrInvalidInput}
	}
	commit, err := lookup.BranchHead(ctx, conn, inv.CredentialRepositoryID, branch)
	switch {
	case errors.Is(err, vcs.ErrSignInRefused):
		return "", reconnectRequired(conn, err)
	case definitive(err):
		return "", userRefusal{text: fmt.Sprintf("the VCS connection finds no branch %s in %s; a credential is used only with a branch: check the inventory's branch and what the connection may read, then request a sync again", branch, inv.VCSRepository), cause: errors.Join(ansible.ErrInvalidInput, err)}
	case err != nil:
		return "", fmt.Errorf("reading the branch of inventory %s: %w: %w", inv.ID, errProviderUnanswered, err)
	}
	return commit, nil
}

// reconnectRequired is the refusal of a sync whose connection can no longer get a token of its provider.
func reconnectRequired(conn *models.VCSConnection, err error) error {
	return userRefusal{text: fmt.Sprintf("the VCS provider no longer renews the access of the VCS connection %q; reconnect it, then request a sync again. If reconnecting fails too, an administrator has to check the app registration this installation signs in with", conn.AccountName), cause: errors.Join(ansible.ErrInvalidInput, err)}
}

func approvedRepositoryUnreadable(inv *models.AnsibleInventory, err error) error {
	return userRefusal{text: fmt.Sprintf("the VCS connection cannot read the repository %s, which the inventory's credential is approved for; check that the repository exists and what the connection may read, then request a sync again", inv.VCSRepository), cause: errors.Join(ansible.ErrInvalidInput, err)}
}

// definitive reports whether asking the VCS provider again would get the same refusal.
func definitive(err error) bool {
	return errors.Is(err, vcs.ErrRepositoryUnreadable) || errors.Is(err, vcs.ErrNoRepositoryLookup)
}

type cloneRepositoryBinding struct {
	resource, id          any
	repositoryID, current *string
	configuredName        string
}

const workItemRepositoryChanged = "The repository changed after this work item was requested."

func workItemRepositoryMatches(item *models.WorkItem, repositoryID *string) bool {
	return item.VCSRepositoryID == nil || *item.VCSRepositoryID == "" ||
		repositoryID != nil && *item.VCSRepositoryID == *repositoryID
}

func (h *RunnerAgentHandler) confirmCloneRepository(ctx context.Context, item *models.WorkItem, conn *models.VCSConnection, repo string, link *cloneRepositoryBinding) (string, error) {
	if link == nil {
		return repo, nil
	}
	matches := workItemRepositoryMatches(item, link.repositoryID)
	if item.HasModuleCaptureRepositoryName() {
		matches = *item.VCSRepositoryID == models.ModuleCaptureRepositoryName(conn.ID, repo)
	}
	if !matches {
		return "", userRefusal{text: workItemRepositoryChanged, cause: ansible.ErrInvalidInput}
	}
	name, err := h.vcsRegistry.CheckRepositoryIdentity(ctx, h.db, conn, link.resource, link.id, vcs.RepositoryBinding{
		ID: link.repositoryID, ConfiguredName: repo, CurrentName: link.current,
	})
	if errors.Is(err, vcs.ErrRepositoryIdentityNotFound) {
		return "", userRefusal{text: err.Error(), cause: ansible.ErrInvalidInput}
	}
	return name, err
}

// cloneSourceFor resolves a capture's clone through the connection lookup names, within the
// target's organization: a target naming another organization's connection resolves to nothing.
func (h *RunnerAgentHandler) cloneSourceFor(ctx context.Context, item *models.WorkItem, gate *handoutGate, lookup func(*repository.OrganizationScope) (*models.VCSConnection, error), repo, branch string, link *cloneRepositoryBinding) (*runnercontract.CloneSource, error) {
	if h.vcsRegistry == nil {
		return nil, fmt.Errorf("VCS providers are not configured: %w", ansible.ErrInvalidInput)
	}
	conn, err := h.resolveCloneConnection(ctx, gate, lookup)
	if err != nil {
		return nil, err
	}
	name, err := h.confirmCloneRepository(ctx, item, conn, repo, link)
	if err != nil {
		return nil, err
	}
	if link != nil && item.VCSRepositoryID != nil && *item.VCSRepositoryID != "" &&
		(item.Kind == models.WorkItemModuleTagSnapshot || item.Kind == models.WorkItemPlaybookSnapshot) {
		link.configuredName = repo
		gate.trackedClone, gate.trackedConnection = link, conn.ID
	}
	return h.cloneSource(ctx, item, gate, conn, name, branch)
}

func (h *RunnerAgentHandler) resolveCloneConnection(ctx context.Context, gate *handoutGate, lookup func(*repository.OrganizationScope) (*models.VCSConnection, error)) (*models.VCSConnection, error) {
	conn, err := lookup(repository.NewOrganizationScope(h.db).WithContext(ctx))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("%w: %w", repository.ErrVCSConnectionUnavailable, err)
	}
	if err != nil {
		return nil, fmt.Errorf("loading the connection for the capture: %w", err)
	}
	gate.lookupConnection, gate.connectionID = lookup, conn.ID
	return conn, nil
}

// cloneSource prepares the clone inputs of every work item that clones a repository: a workspace's
// configuration capture, a playbook capture, a module tag capture and an inventory file sync. The
// credential in them is limited the same way for all four:
//
//   - A connection with a stored credential is refused, before any token is fetched, for a work
//     item on an agent pool while the organization does not allow stored credentials there
//     (#1113, D2, owner decision Q13). The final authorization reads the setting again (#1262, D3).
//     Hosted capacity, where captures are placed, takes a stored credential whatever the setting.
//   - A GitHub App connection yields a token limited to repo, read-only
//     (ProviderRegistry.RepositoryToken), never the installation's own. GitHub's refusal of that
//     token fails the work item with a reason that names the repository; any other failure answers
//     500 and leaves the work item for a retry.
//
// No database lock is held while the token is fetched. The token travels beside the URL, never
// inside it, so the executor can hand it to git without putting it in an argument or a file
// (decision 18).
func (h *RunnerAgentHandler) cloneSource(ctx context.Context, item *models.WorkItem, gate *handoutGate, conn *models.VCSConnection, repo, branch string) (*runnercontract.CloneSource, error) {
	if conn.Provider == models.VCSProviderGit {
		if conn.OrganizationID != item.OrganizationID {
			return nil, fmt.Errorf("the Git connection belongs to another organization: %w", ansible.ErrInvalidInput)
		}
		if err := repository.LoadGitClonePolicy(h.db.WithContext(ctx), conn); err != nil {
			return nil, err
		}
	}
	if err := h.checkStoredCredential(ctx, item, gate, conn); err != nil {
		return nil, err
	}
	provider, err := h.vcsRegistry.GetProvider(conn)
	if err != nil {
		return nil, fmt.Errorf("selecting the VCS provider: %w", errors.Join(ansible.ErrInvalidInput, err))
	}
	if git, ok := provider.(vcs.CloneSourceProvider); ok {
		clone, err := git.CloneSource(ctx, conn, repo)
		if err != nil {
			if errors.Is(err, repository.ErrGitSecretUnreadable) {
				return nil, userRefusal{text: "The stored Git credential cannot be read.", cause: ansible.ErrInvalidInput}
			}
			return nil, fmt.Errorf("preparing the guarded Git clone source: %w", errors.Join(ansible.ErrInvalidInput, err))
		}
		clone.Branch = branch
		return clone, nil
	}
	// A GitHub App connection's repository is asked for by name, so the name is one before anything
	// is asked or said about it: a stored value of another shape is never sent, logged or quoted.
	if conn.Narrowable() && !githubRepositoryName.MatchString(repo) {
		return nil, userRefusal{text: fmt.Sprintf("the repository stored for this capture on VCS connection %q is not of the form owner/name; correct it on the workspace, playbook, module or inventory that names it", conn.AccountName), cause: ansible.ErrInvalidInput}
	}
	token, err := h.vcsRegistry.RepositoryToken(ctx, conn, repo)
	if errors.Is(err, vcs.ErrRepositoryTokenRefused) {
		if item.Kind == models.WorkItemInventoryFileSync {
			// Read on the inventory, whose readers see its repository.
			return nil, fmt.Errorf("%w: %w", err, ansible.ErrInvalidInput)
		}
		// A capture's failure is stored on its work item and copied to what it captures for, where
		// people read it who may not read the repository's name. So it says which connection and
		// what to change, and neither the name nor the provider's own words.
		return nil, userRefusal{text: repositoryNotReadable(conn), cause: errors.Join(ansible.ErrInvalidInput, err)}
	}
	if err != nil {
		return nil, fmt.Errorf("%w for %s: %w", errCloneToken, repo, err)
	}
	if branch == "" && item.Kind != models.WorkItemConfigurationSnapshot {
		branch = "main"
	}
	clone := cloneSourceFromURL(provider.BuildCloneURL(conn, token, repo), branch)
	if clone == nil {
		return nil, fmt.Errorf("the repository clone URL is invalid: %w", ansible.ErrInvalidInput)
	}
	return clone, nil
}

// checkStoredCredential refuses, with ansible.ErrInvalidInput, to hand a stored credential of conn to a
// work item on an agent pool while the organization does not allow that (#1113, D2). When it does, gate
// makes the final authorization read the setting again.
func (h *RunnerAgentHandler) checkStoredCredential(ctx context.Context, item *models.WorkItem, gate *handoutGate, conn *models.VCSConnection) error {
	if !conn.UsesStoredCloneCredential() || item.AgentPoolID == nil {
		return nil
	}
	var pool models.AgentPool
	if err := h.db.WithContext(ctx).Select("id", "name", "kind").First(&pool, "id = ?", *item.AgentPoolID).Error; err != nil {
		return fmt.Errorf("loading the pool of %s: %w", item.ID, err)
	}
	if pool.IsHosted() {
		return nil
	}
	var org models.Organization
	if err := h.db.WithContext(ctx).Select("id", "allow_stored_vcs_credentials_on_agent_pools").First(&org, "id = ?", item.OrganizationID).Error; err != nil {
		return fmt.Errorf("loading organization %s: %w", item.OrganizationID, err)
	}
	if !org.AllowStoredVCSCredentialsOnAgentPools {
		return fmt.Errorf("%s: %w", ansible.StoredCredentialRefusal(conn, pool.Name), ansible.ErrInvalidInput)
	}
	// A stored credential bound for a customer pool: the final authorization reads the setting again
	// (#1262, D3). A narrowable GitHub App connection yields only a repository-scoped token or an error,
	// never a stored credential.
	gate.storedRefusal = ansible.StoredCredentialRefusal(conn, pool.Name)
	return nil
}

// githubRepositoryName is a GitHub repository's full name: an owner and a name, of the characters
// GitHub allows in them. An owner may hold an underscore: the login of a managed user account on
// GitHub Enterprise does.
var githubRepositoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

// userRefusal is a refusal whose text is written for the person who reads the failed work item. Its
// cause is kept for errors.Is and is not part of the text.
type userRefusal struct {
	text  string
	cause error
}

func (r userRefusal) Error() string { return r.text }
func (r userRefusal) Unwrap() error { return r.cause }

// repositoryNotReadable is what a user is told when GitHub issues no token for a capture's
// repository to the App installation of conn: which connection, and what to change.
func repositoryNotReadable(conn *models.VCSConnection) string {
	return fmt.Sprintf("the GitHub App installation of VCS connection %q cannot read the repository this capture is for; give the installation repository access to it on GitHub, with read access to contents, or correct the repository's name where it is set if the repository was renamed or moved",
		conn.AccountName)
}

// cloneSourceFromURL splits a credential-embedded clone URL into the bare URL and its credential.
func cloneSourceFromURL(raw, branch string) *runnercontract.CloneSource {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	src := &runnercontract.CloneSource{Branch: branch}
	if u.User != nil {
		src.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			src.Token = pw
		} else {
			// A bare token as the user part: git sends it as the password.
			src.Token, src.Username = src.Username, "x-access-token"
		}
		u.User = nil
	}
	src.URL = u.String()
	return src
}

// orgAzureSubscription is the organization's Azure subscription, the last fallback of a VCS inventory
// file that names none.
func (h *RunnerAgentHandler) orgAzureSubscription(orgID uuid.UUID) (string, error) {
	if h.azureOIDCRepo == nil {
		return "", nil
	}
	configs, err := h.azureOIDCRepo.GetByOrganization(orgID)
	if err != nil {
		return "", err
	}
	if len(configs) == 0 {
		return "", nil
	}
	return strings.TrimSpace(configs[0].SubscriptionID), nil
}

// jobOutputWorkItem appends a chunk of a work item's output to its record and sync history.
func (h *RunnerAgentHandler) jobOutputWorkItem(c *gin.Context, id string, req JobOutputRequest) {
	item, ok := h.loadWorkItem(c, id)
	if !ok || !h.authorizeRunnerForWorkItem(c, item, true) {
		return
	}
	// The attempt fence (#1166, D1): the placement record and the output are written in one
	// transaction that locks the work item and checks the attempt still holds it, so a cancel or a
	// terminal write is ordered before or after the whole call.
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if !lockHeldWorkItem(c, tx, item) {
			return errHandoutRefused
		}
		scoped := *h
		scoped.db = tx
		if err := scoped.recordImagePull(c.Request.Context(), &models.WorkItem{}, id, item.RunnerID, item.Attempt, req.Placement, []string{"running"}); err != nil {
			return err
		}
		scoped.recordPlacement(models.JobTypeWorkItem, id, req.Placement)
		if req.Output != "" {
			return ansible.NewWorkItemRuntime(tx, nil, nil).AppendOutput(item, req.Output)
		}
		return nil
	})
	if err != nil {
		if !c.Writer.Written() {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	response.Status(c, http.StatusOK, "ok")
}

// workItemStatus answers a work item's status poll.
func (h *RunnerAgentHandler) workItemStatus(c *gin.Context, id string) {
	item, ok := h.loadWorkItem(c, id)
	if !ok || !h.authorizeRunnerForWorkItem(c, item, false) {
		return
	}
	response.Status(c, http.StatusOK, item.Status)
}

// maxSnapshotBytes bounds one snapshot upload.
const maxSnapshotBytes = runnercontract.MaxSnapshotBytes

// UploadSnapshot stores the tarball a work item captured. HeaderSnapshotCommit carries its commit
// and HeaderSnapshotBranch carries the branch for a configuration captured at branch head.
// POST /api/v2/runner/jobs/:id/snapshot
func (h *RunnerAgentHandler) UploadSnapshot(c *gin.Context) {
	id := c.Param("id")
	if !isWorkItem(id) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "only a work item uploads a snapshot")
		return
	}
	item, ok := h.loadWorkItem(c, id)
	if !ok || !h.authorizeRunnerForWorkItem(c, item, true) {
		return
	}
	if item.Finished() {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the work item has finished")
		return
	}
	if h.snapshotAuthorized != nil {
		h.snapshotAuthorized(item.ID)
	}
	if item.Kind == models.WorkItemConfigurationPrepare {
		h.uploadPreparation(c, item)
		return
	}
	snapshotOfPlaybook := item.Kind == models.WorkItemPlaybookSnapshot && item.PlaybookID != nil
	snapshotOfRun := item.Kind == models.WorkItemConfigurationSnapshot && item.RunID != nil
	snapshotOfModule := item.Kind == models.WorkItemModuleTagSnapshot && item.ModuleID != nil
	if !snapshotOfPlaybook && !snapshotOfRun && !snapshotOfModule {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "this work item captures no snapshot")
		return
	}
	if h.storageClient == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Object storage is not configured")
		return
	}
	manifestSize, ok := uploadedManifestSize(c)
	if !ok {
		return
	}
	limit := maxSnapshotBytes + manifestSize
	if snapshotOfPlaybook {
		limit = maxPlaybookSnapshotBytes + manifestSize
		if c.Request.ContentLength > limit {
			jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", oversizedPlaybookSnapshot)
			return
		}
		if !snapshotbudget.TryReceive(item.OrganizationID) {
			snapshotbudget.WriteBusy(c)
			return
		}
		defer snapshotbudget.ReleaseReceive(item.OrganizationID)
	}
	// A module's snapshot is not stored encrypted; the others are, up to the installation's size.
	oversized := "the snapshot exceeds the size limit"
	if snapshotOfPlaybook {
		oversized = oversizedPlaybookSnapshot
	}
	if !snapshotOfModule {
		key := models.ConfigurationCaptureKey("cv", "upload")
		if snapshotOfPlaybook {
			key = ansible.PlaybookCaptureKey(uuid.Nil, uuid.Nil)
		}
		if sealed, refusal := sealedUploadLimit(h.storageClient, key, limit-manifestSize, ""); refusal != "" {
			limit, oversized = sealed+manifestSize, refusal
		}
	}
	if snapshotOfModule {
		finish, ok := h.publishLimiter.admit(c, item.OrganizationID)
		if !ok {
			return
		}
		defer finish()
	}

	defer runnerArtifactUpload.start(c)()
	commit := strings.TrimSpace(c.GetHeader(runnercontract.HeaderSnapshotCommit))
	body := http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	var data []byte
	switch {
	case snapshotOfModule:
		// The publisher unpacks a module on disk, so its archive goes there too.
		file, size, err := spoolSnapshot(body)
		defer closeSpool(file)
		if !acceptSnapshotBody(c, size-manifestSize, err, oversized) {
			return
		}
		// A module version records nothing of its capture, so the manifest is checked and dropped.
		archiveSize, raw := size-manifestSize, make([]byte, manifestSize)
		_, err = file.ReadAt(raw, archiveSize)
		if err == nil {
			if _, ok := uploadedManifest(c, raw); !ok {
				return
			}
			err = file.Truncate(archiveSize)
		}
		if err != nil {
			logger.Errorf("storing a snapshot upload: %v", err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "storing the snapshot failed")
			return
		}
		h.publishModuleSnapshot(c, item, commit, file)
		return
	case snapshotOfPlaybook:
		file, size, err := spoolSnapshot(body)
		defer closeSpool(file)
		if !acceptSnapshotBody(c, size-manifestSize, err, oversized) {
			return
		}
		// The shared memory slot only covers loading and storing the completed upload.
		if err := snapshotbudget.Acquire(c.Request.Context()); err != nil {
			jsonapi.WriteError(c, http.StatusRequestTimeout, "Request Timeout", "the upload timed out waiting to process the snapshot")
			return
		}
		defer snapshotbudget.Release()
		data = make([]byte, size)
		if _, err := io.ReadFull(file, data); err != nil {
			logger.Errorf("loading a spooled playbook snapshot: %v", err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "storing the snapshot failed")
			return
		}
	default:
		var err error
		data, err = io.ReadAll(body)
		if !acceptSnapshotBody(c, int64(len(data))-manifestSize, err, oversized) {
			return
		}
	}
	archiveSize := int64(len(data)) - manifestSize
	manifest, ok := uploadedManifest(c, data[archiveSize:])
	if !ok {
		return
	}
	data = data[:archiveSize]
	if snapshotOfRun {
		branch := c.GetHeader(runnercontract.HeaderSnapshotBranch)
		h.storeRunConfiguration(c, item, commit, branch, manifest, data)
		return
	}
	if err := h.storePlaybookSnapshot(c.Request.Context(), item, commit, manifest, data); err != nil {
		writePlaybookUploadError(c, item.ID, err)
		return
	}
	response.Status(c, http.StatusOK, "stored")
}

// uploadedManifestSize is how much of the body the capture's manifest takes, 0 when there is none, or
// answers a size no manifest has and returns false.
func uploadedManifestSize(c *gin.Context) (int64, bool) {
	header := c.GetHeader(runnercontract.HeaderSnapshotManifestSize)
	if header == "" {
		return 0, true
	}
	size, err := strconv.ParseInt(header, 10, 64)
	if err != nil || size < 1 || size > runnercontract.MaxManifestBytes {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the size of the snapshot's manifest is not valid")
		return 0, false
	}
	return size, true
}

// uploadedManifest returns what the capture recorded, as it is stored with the upload, or answers a
// manifest no capture makes and returns false.
func uploadedManifest(c *gin.Context, raw []byte) (datatypes.JSON, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	manifest, err := runnercontract.DecodeCaptureManifest(raw)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the snapshot's manifest is not valid")
		return nil, false
	}
	stored, err := manifest.Stored()
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	return stored, true
}

// acceptSnapshotBody answers a snapshot body that could not be read whole, or is empty, and returns
// false for it.
func acceptSnapshotBody(c *gin.Context, size int64, err error, oversized string) bool {
	var tooLarge *http.MaxBytesError
	var file *fs.PathError
	switch {
	case errors.As(err, &tooLarge):
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", oversized)
	case errors.As(err, &file): // of the temporary file: the body is no file
		logger.Errorf("storing a snapshot upload: %v", err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "storing the snapshot failed")
	case err != nil:
		logger.Warnf("reading a snapshot upload: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "reading the snapshot failed")
	case size <= 0:
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the snapshot is empty")
	default:
		return true
	}
	return false
}

// spoolSnapshot copies a snapshot to a temporary file and returns it rewound, with its size. The
// file loses its name at once, so that a killed process leaves none behind. The caller passes it to
// closeSpool, also after an error.
func spoolSnapshot(body io.Reader) (*os.File, int64, error) {
	file, err := os.CreateTemp("", "snapshot-*")
	if err != nil {
		return nil, 0, fmt.Errorf("creating a temporary file: %w", err)
	}
	if err := os.Remove(file.Name()); err != nil {
		return file, 0, fmt.Errorf("unlinking the temporary file: %w", err)
	}
	size, err := io.Copy(file, body)
	if err != nil {
		return file, size, err
	}
	_, err = file.Seek(0, io.SeekStart)
	return file, size, err
}

func closeSpool(file *os.File) {
	if file == nil {
		return
	}
	if err := file.Close(); err != nil {
		logger.Warnf("closing the temporary file %s: %v", file.Name(), err)
	}
}

// publishModuleSnapshot publishes the module version a module_tag_snapshot captured (#938). The
// commit is recorded on the work item only once the version is published, which is what its
// completion checks. A version that exists, whether an alias tag's capture or a manual upload
// published it first, answers 409 and publishes nothing.
func (h *RunnerAgentHandler) publishModuleSnapshot(c *gin.Context, item *models.WorkItem, commit string, snapshot io.Reader) {
	if h.modulePublisher == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Module publishing is not configured")
		return
	}
	if gitargs.CommitSHARe.FindString(commit) == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the snapshot names no commit")
		return
	}
	if item.RequestedCommit != "" && item.RequestedCommit != commit {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the snapshot does not match the requested commit")
		return
	}
	// Publication holds the work item's row in its own transaction, before it writes storage, so a
	// cancellation or reclaim that lands while this request is in flight waits for it and one that
	// landed first is seen: a capture that lost its authority publishes neither a version nor an
	// archive. The commit, the completion's proof, is recorded in that transaction too, so a
	// version exists exactly when its proof does.
	conflict := ""
	ctx := c.Request.Context()
	version, err := h.modulePublisher.PublishCapturedVersion(ctx, *item.ModuleID, item.RequestedRef, commit, snapshot,
		func(tx *gorm.DB) error {
			var locked models.WorkItem
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status", "runner_id", "attempt").First(&locked, "id = ?", item.ID).Error; err != nil {
				return err
			}
			if conflict = heldConflict(&locked, item); conflict != "" {
				return errCaptureNotHeld
			}
			return tx.Model(&models.WorkItem{}).Where("id = ?", item.ID).Update("commit", commit).Error
		})
	var registryLimit *repository.ErrRegistryStorageLimitReached
	storageQuotaReached := errors.Is(err, repository.ErrStorageQuotaReached)
	if storageQuotaReached || errors.As(err, &registryLimit) {
		reason := repository.ErrStorageQuotaReached.Error()
		if !storageQuotaReached {
			reason = registryLimit.Error()
		}
		alreadyPublished := false
		ok := h.finalizeHandout(c, item.OrganizationID, func(tx *gorm.DB) bool {
			return lockHeldWorkItem(c, tx, item)
		}, func(tx *gorm.DB) error {
			var current models.WorkItem
			if err := tx.Select("commit").Take(&current, "id = ?", item.ID).Error; err != nil {
				return fmt.Errorf("reading the registry capture's publication: %w", err)
			}
			if current.Commit != "" {
				alreadyPublished = true
				return nil
			}
			ctx := c.Request.Context()
			finished, err := ansible.NewWorkItemRuntime(tx, nil, nil).FinishedContext(ctx, item, models.WorkItemStatusFailed, reason, nil)
			if err != nil {
				return fmt.Errorf("failing the registry capture: %w", err)
			}
			if finished {
				return apikey.NewService(repository.NewAPIKeyRepository(tx), nil, nil, nil).
					RevokeJobAttemptTokens(models.JobTypeWorkItem, item.ID, max(item.Attempt, 1))
			}
			return nil
		})
		if ok && alreadyPublished {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", registry.ErrVersionExists.Error())
		} else if ok {
			writeRegistryPublishLimit(c, err)
		}
		return
	}
	switch {
	case conflict != "":
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", conflict)
		return
	case errors.Is(err, registry.ErrVersionExists):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return
	case errors.Is(err, registry.ErrArchiveTooLarge):
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", err.Error())
		return
	case err != nil:
		logger.Errorf("publishing the capture of work item %s: %v", item.ID, err)
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return
	}
	logger.Infof("Published version %s of module %s from capture %s", version.Version, *item.ModuleID, item.ID)
	response.Status(c, http.StatusOK, "published")
}

// errCaptureNotHeld ends a capture's write when its work item no longer belongs to the request.
var errCaptureNotHeld = errors.New("the capture no longer holds its work item")

// heldConflict says why a work item, read under its row lock, no longer belongs to the request
// authorized for it as authorized, or "" when it still does: it is running, held by the same
// runner in the same attempt (#938). The attempt can advance between authorization and the lock.
func heldConflict(locked, authorized *models.WorkItem) string {
	if locked.Status != models.WorkItemStatusRunning {
		return "the work item has finished"
	}
	sameRunner := (locked.RunnerID == nil) == (authorized.RunnerID == nil) &&
		(locked.RunnerID == nil || *locked.RunnerID == *authorized.RunnerID)
	if !sameRunner || max(locked.Attempt, 1) != max(authorized.Attempt, 1) {
		return "a later attempt of this work item exists"
	}
	return ""
}

// storeRunConfiguration makes a configuration_snapshot's upload the configuration of its run
// (#933, decision 18; #938). One transaction takes the workspace mutation guard before locking the
// work item and the run, matching workspace deletion's order. It checks that the work item is still
// the attempt the request was authorized for. The orchestrator's conversion of a run
// without a version takes the same mutation guard and serializes with the upload. The upload fills the
// version the run holds at that moment: a fetching one, once, at its requested commit; for a run
// that still has none, a new version created and attached here. An uploaded version never changes
// again, and a capture canceled or reclaimed meanwhile changes nothing. The run's pool is woken
// once its configuration is uploaded.
func (h *RunnerAgentHandler) storeRunConfiguration(c *gin.Context, item *models.WorkItem, commit, branch string, manifest datatypes.JSON, data []byte) {
	var run models.Run
	conflict, notFound := "", false
	// The transaction, its row-lock waits included, follows the request: an upload whose request
	// ends stops waiting and changes nothing.
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		var parent models.Run
		if err := tx.Select("workspace_id").Take(&parent, "id = ?", *item.RunID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				notFound = true
				return nil
			}
			return fmt.Errorf("reading the snapshot's run: %w", err)
		}
		if err := repository.NewWorkspaceRepository(tx).LockMutation(parent.WorkspaceID); err != nil {
			return err
		}
		var locked models.WorkItem
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status", "runner_id", "attempt").First(&locked, "id = ?", item.ID).Error; err != nil {
			return err
		}
		if conflict = heldConflict(&locked, item); conflict != "" {
			return nil
		}
		// Read before locking the run so a legacy capture takes the capture lock before the
		// run row, in the same order as a delivery that supersedes a run.
		runQuery := func() *gorm.DB {
			return tx.Select("id", "workspace_id", "agent_pool_id", "agent_pool_source", "configuration_version_id", "operation")
		}
		if err := runQuery().First(&run, "id = ?", *item.RunID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				notFound = true
				return nil
			}
			return err
		}
		if run.ConfigurationVersionID == nil {
			if err := repository.AttachFetchingVersion(tx, &run); err != nil {
				if errors.Is(err, repository.ErrCaptureLinkChanged) {
					conflict = "the workspace's repository link changed"
					return nil
				}
				return err
			}
		} else if err := runQuery().Clauses(clause.Locking{Strength: "UPDATE"}).First(&run, "id = ?", run.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				notFound = true
				return nil
			}
			return err
		}
		cvID := *run.ConfigurationVersionID
		var cv models.ConfigurationVersion
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cv, "id = ?", cvID).Error; err != nil {
			return err
		}
		switch {
		case cv.Status != models.ConfigurationVersionStatusFetching:
			conflict = "the configuration was already captured"
			return nil
		case cv.CommitHash != "" && commit != cv.CommitHash:
			conflict = "the snapshot is not of the requested commit"
			return nil
		}
		// A version with a tool stays fetching once its snapshot is accepted: its preparation says
		// that it was. Checked before anything is written to object storage.
		if cv.PreparationSettings != nil {
			_, err := repository.NewPreparationRepository(tx).GetByConfigurationVersion(c.Request.Context(), cv.ID)
			if err == nil {
				conflict = "the configuration was already captured"
				return nil
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}
		// Object storage is outside this transaction: a canceled write can still land after the
		// rollback. Each upload therefore writes its own object, recorded below with the status, so
		// a late write lands where nothing reads (R-48, R-49).
		key := models.ConfigurationCaptureKey(cv.ID, uuid.NewString())
		if err := h.storageClient.Put(c.Request.Context(), key, data); err != nil {
			return fmt.Errorf("storing the configuration of run %s: %w", run.ID, err)
		}
		// With a tool the upload is the source of the preparation, not yet the version's archive.
		updates := map[string]any{"capture_manifest": manifest}
		if cv.PreparationSettings == nil {
			updates["status"], updates["archive_key"] = models.ConfigurationVersionStatusUploaded, key
		}
		if cv.CommitHash == "" && commit != "" {
			updates["commit_hash"] = commit
			if cv.FetchRef == "" && cv.SourceBranch == "" && branch != "" &&
				utf8.ValidString(branch) && utf8.RuneCountInString(branch) <= 255 {
				updates["source_branch"] = branch
			}
		}
		res := tx.Model(&models.ConfigurationVersion{}).Where("id = ? AND status = ?", cv.ID, models.ConfigurationVersionStatusFetching).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return fmt.Errorf("configuration version %s left fetching while it was held", cv.ID)
		}
		if commit != "" {
			if err := tx.Model(&models.WorkItem{}).Where("id = ?", item.ID).Update("commit", commit).Error; err != nil {
				return err
			}
		}
		if cv.PreparationSettings == nil {
			return nil
		}
		return h.requestPreparation(c.Request.Context(), tx, &run, &cv, manifest, key)
	})
	switch {
	case err != nil:
		logger.Errorf("storing the configuration of run %s: %v", *item.RunID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	case notFound:
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run not found")
		return
	case conflict != "":
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", conflict)
		return
	}
	h.wakeRunPool(c, &run)
	if run.Status.IsFinal() {
		// It cannot be prepared, so its turn passes on.
		h.wakeBehindClaim(c.Request.Context(), item.ID)
	}
	response.Status(c, http.StatusOK, "stored")
}

// requestPreparation creates the preparation of an accepted snapshot and its work item, in the
// transaction that accepts it. A preparation for which no command is known ends the version and the
// run, and is kept failed, so that the run shows why.
func (h *RunnerAgentHandler) requestPreparation(ctx context.Context, tx *gorm.DB, run *models.Run,
	cv *models.ConfigurationVersion, manifest datatypes.JSON, sourceKey string,
) error {
	chosen := cv.PreparationSettings
	p := &models.Preparation{
		ConfigurationVersionID: &cv.ID, Tool: chosen.Tool, SourceArchiveKey: sourceKey,
		// The directories were checked when the version recorded them.
		Directory: strings.TrimPrefix(path.Clean("/"+chosen.Directory), "/"),
	}
	found, err := runnercontract.StoredManifest(manifest)
	if err != nil {
		return err
	}
	var packageManager string
	if found != nil && found.Preparation != nil && found.Preparation.Tool == chosen.Tool {
		p.Language, packageManager = found.Preparation.Language, found.Preparation.PackageManager
	}
	definition, known := h.preparationTools().Lookup(chosen.Tool)
	if !known {
		err = fmt.Errorf("there is no tool %q", chosen.Tool)
	} else {
		p.Command, err = definition.CommandFor(chosen.Command, p.Language, packageManager)
	}
	preparations := repository.NewPreparationRepository(tx)
	if err != nil {
		reason := "preparing the configuration: " + err.Error()
		now := time.Now().UTC()
		p.Status, p.ErrorMessage, p.FinishedAt = models.PreparationStatusFailed, reason, &now
		if err := preparations.Create(ctx, p); err != nil {
			return err
		}
		return repository.EndUnpreparable(tx, run, cv.ID, reason)
	}
	if err := preparations.Create(ctx, p); err != nil {
		return err
	}
	_, err = preparations.RequestItem(ctx, run, p.ID)
	return err
}

// wakeRunPool wakes the launchers of the run's pool, now that its configuration is uploaded.
func (h *RunnerAgentHandler) wakeRunPool(c *gin.Context, run *models.Run) {
	if run.AgentPoolID == nil {
		return
	}
	var pool models.AgentPool
	hosted := h.db.WithContext(c.Request.Context()).Select("id", "kind").First(&pool, "id = ?", *run.AgentPoolID).Error == nil && pool.IsHosted()
	wakeup.Publish(c.Request.Context(), h.wakeRedis, wakeup.KeyForPool(run.AgentPoolID.String(), hosted))
}

// wakeBehindClaim wakes the launchers of the runs that waited behind the claim jobID, which ended.
func (h *RunnerAgentHandler) wakeBehindClaim(ctx context.Context, jobID string) {
	db := h.db.WithContext(ctx)
	runs := db.Model(&models.Run{}).Where("id = ?", jobID)
	if isWorkItem(jobID) {
		runs = db.Model(&models.Run{}).Where("id IN (?)", db.Model(&models.WorkItem{}).Select("run_id").Where("id = ?", jobID))
	}
	var workspaceIDs []string
	if err := runs.Pluck("workspace_id", &workspaceIDs).Error; err != nil {
		logger.Warnf("Waking the runs behind %s: %v", jobID, err)
		return
	}
	repository.NewRunRepository(db).WakeWaitingRuns(workspaceIDs...)
}
