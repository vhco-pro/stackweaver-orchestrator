// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// withSubmodules asks a capture for the submodules of the repository at source too, when asked is true
// (#1628, D1). gate makes the final authorization record both, once per attempt.
func withSubmodules(clone *runnercontract.CloneSource, item *models.WorkItem, gate *handoutGate, source captureSource, asked bool) {
	asked = asked && !clone.CheckAddress
	if asked {
		clone.Submodules, clone.SubmodulePublicHosts = true, settings.SubmodulePublicHosts(os.Getenv)
	}
	gate.submoduleSource = source.handedTo(item, asked)
}

// recordSubmoduleSource records source as the one that the attempt of item, which is locked, is handed
// its repository from. The same handout may be repeated. Another source is refused with
// ansible.ErrInvalidInput: the attempt may hold the first one's content, and a submodule's token must
// come from the connection that this content came from.
func recordSubmoduleSource(tx *gorm.DB, item *models.WorkItem, source string) error {
	var current models.WorkItem
	if err := tx.Select("id", "submodule_source", "submodule_source_attempt").First(&current, "id = ?", item.ID).Error; err != nil {
		return fmt.Errorf("reading work item %s: %w", item.ID, err)
	}
	attempt := max(item.Attempt, 1)
	if current.SubmoduleSourceAttempt == attempt {
		if current.SubmoduleSource != source {
			return fmt.Errorf("the repository's source changed after the capture started: %w", ansible.ErrInvalidInput)
		}
		return nil
	}
	return tx.Model(&models.WorkItem{}).Where("id = ?", item.ID).UpdateColumns(map[string]any{
		"submodule_source": source, "submodule_source_attempt": attempt,
	}).Error
}

// captureSource is where the repository of a capture that can clone submodules is read.
type captureSource struct {
	connectionID       uuid.UUID
	repository, branch string
	// connection resolves connectionID for the project, as the clone inputs do.
	connection func(*repository.OrganizationScope) (*models.VCSConnection, error)
}

// handedTo identifies the source as handed to item, with submodules or without
// (WorkItem.SubmoduleSource).
func (s captureSource) handedTo(item *models.WorkItem, submodules bool) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %t %s %q %q", item.ID, submodules, s.connectionID, s.repository, s.branch))
	return hex.EncodeToString(sum[:])
}

// errSubmoduleRefused marks a repository that a capture gets no token for. Its cause is logged and
// never answered: the caller must not learn whether the repository exists.
var errSubmoduleRefused = errors.New("no token for the submodule's repository")

// SubmoduleToken handles POST /api/v2/runner/work-items/:id/submodule-tokens (#1628, D3): the token
// that reads one submodule of a capture's repository. The capture's own source decides which: the
// project must be able to use that repository through the source's connection, as it uses the
// repository itself. The final authorization is that of the capture's artifacts, and counts the token.
func (h *RunnerAgentHandler) SubmoduleToken(c *gin.Context) {
	item, ok := h.loadWorkItem(c, c.Param("id"))
	if !ok || !h.authorizeRunnerForWorkItem(c, item, true) {
		return
	}
	var req runnercontract.SubmoduleTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "host and repository are required")
		return
	}
	if submoduleTokensLeft(item) == 0 {
		writeSubmoduleLimit(c)
		return
	}
	var gate handoutGate
	token, err := h.submoduleToken(c.Request.Context(), item, &gate, req)
	if submoduleRefused(err) {
		writeSubmoduleRefusal(c, item, err)
		return
	}
	if err != nil {
		// Retryable: the provider or the database did not answer.
		logger.Warnf("work item %s: preparing a submodule's token: %v", item.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Service Unavailable")
		return
	}
	if h.finalizeHandout(c, item.OrganizationID, func(tx *gorm.DB) bool { return lockHeldWorkItem(c, tx, item) }, func(tx *gorm.DB) error {
		return issueSubmoduleToken(c, tx, item, &gate)
	}) {
		c.JSON(http.StatusOK, token)
	}
}

// issueSubmoduleToken confirms, with the work item locked, what the token was prepared from, and counts
// it.
func issueSubmoduleToken(c *gin.Context, tx *gorm.DB, item *models.WorkItem, gate *handoutGate) error {
	var current models.WorkItem
	if err := tx.Select("id", "attempt", "submodule_tokens", "submodule_tokens_attempt").First(&current, "id = ?", item.ID).Error; err != nil {
		return fmt.Errorf("reading work item %s: %w", item.ID, err)
	}
	if item.Kind == models.WorkItemConfigurationSnapshot && item.RunID != nil {
		if err := authorizeCaptureSource(tx, item, nil); err != nil {
			if errors.Is(err, repository.ErrCaptureLinkChanged) || errors.Is(err, repository.ErrVCSConnectionUnavailable) || errors.Is(err, gorm.ErrRecordNotFound) {
				writeSubmoduleRefusal(c, item, err)
				return errHandoutRefused
			}
			return err
		}
	}
	if _, err := submoduleConnection(tx, item); submoduleRefused(err) {
		writeSubmoduleRefusal(c, item, err)
		return errHandoutRefused
	} else if err != nil {
		return err
	}
	if gate.storedRefusal != "" {
		var org models.Organization
		if err := tx.Select("id", "allow_stored_vcs_credentials_on_agent_pools").First(&org, "id = ?", item.OrganizationID).Error; err != nil {
			return fmt.Errorf("loading organization %s: %w", item.OrganizationID, err)
		}
		if !org.AllowStoredVCSCredentialsOnAgentPools {
			writeSubmoduleRefusal(c, item, errors.New(gate.storedRefusal))
			return errHandoutRefused
		}
	}
	left := submoduleTokensLeft(&current)
	if left == 0 {
		writeSubmoduleLimit(c)
		return errHandoutRefused
	}
	return tx.Model(&models.WorkItem{}).Where("id = ?", item.ID).UpdateColumns(map[string]any{
		"submodule_tokens": runnercontract.MaxSubmodules - left + 1, "submodule_tokens_attempt": max(current.Attempt, 1),
	}).Error
}

// submoduleTokensLeft is how many more tokens the current attempt of item is issued.
func submoduleTokensLeft(item *models.WorkItem) int {
	if item.SubmoduleTokensAttempt != max(item.Attempt, 1) {
		return runnercontract.MaxSubmodules
	}
	return max(runnercontract.MaxSubmodules-item.SubmoduleTokens, 0)
}

// submoduleRefused reports whether asking again would get the same refusal.
func submoduleRefused(err error) bool {
	return errors.Is(err, errSubmoduleRefused) || errors.Is(err, ansible.ErrInvalidInput) || errors.Is(err, gorm.ErrRecordNotFound)
}

func writeSubmoduleRefusal(c *gin.Context, item *models.WorkItem, cause error) {
	logger.Warnf("work item %s: refusing a submodule's token: %v", item.ID, cause)
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeSubmoduleRefused, "Forbidden", "the capture may not read this repository")
}

func writeSubmoduleLimit(c *gin.Context) {
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeSubmoduleLimit, "Forbidden",
		fmt.Sprintf("a capture is given at most %d submodule tokens", runnercontract.MaxSubmodules))
}

// submoduleToken prepares the token of the repository that req names. No database lock is held while
// the provider is asked.
func (h *RunnerAgentHandler) submoduleToken(ctx context.Context, item *models.WorkItem, gate *handoutGate, req runnercontract.SubmoduleTokenRequest) (*runnercontract.SubmoduleToken, error) {
	if h.vcsRegistry == nil {
		return nil, fmt.Errorf("VCS providers are not configured: %w", errSubmoduleRefused)
	}
	conn, err := submoduleConnection(h.db.WithContext(ctx), item)
	if err != nil {
		return nil, err
	}
	if conn.Provider == models.VCSProviderGit {
		return nil, errSubmoduleRefused
	}
	if err := h.checkStoredCredential(ctx, item, gate, conn); err != nil {
		return nil, err
	}
	repo, ok := h.vcsRegistry.RepositoryAt(conn, req.Host, req.Repository)
	if !ok || conn.Provider == models.VCSProviderGitHub && !githubRepositoryName.MatchString(repo) {
		return nil, fmt.Errorf("connection %s names no repository at that address: %w", conn.ID, errSubmoduleRefused)
	}
	// GitHub decides about an App's repository as it issues the token. A stored credential is the same
	// for every repository, so whether it reads this one is asked first.
	if !conn.Narrowable() {
		if err := h.vcsRegistry.CheckRepositoryReadable(ctx, conn, repo); errors.Is(err, vcs.ErrRepositoryNotReadable) {
			return nil, errors.Join(errSubmoduleRefused, err)
		} else if err != nil {
			return nil, err
		}
	}
	token, err := h.vcsRegistry.RepositoryToken(ctx, conn, repo)
	if errors.Is(err, vcs.ErrRepositoryTokenRefused) {
		return nil, errors.Join(errSubmoduleRefused, err)
	}
	if err != nil {
		return nil, fmt.Errorf("fetching the token: %w", err)
	}
	provider, err := h.vcsRegistry.GetProvider(conn)
	if err != nil {
		return nil, fmt.Errorf("selecting the VCS provider: %w", err)
	}
	clone := cloneSourceFromURL(provider.BuildCloneURL(conn, token, repo), "")
	if clone == nil || clone.Token == "" {
		return nil, fmt.Errorf("connection %s holds no credential: %w", conn.ID, errSubmoduleRefused)
	}
	return &runnercontract.SubmoduleToken{Username: clone.Username, Token: clone.Token}, nil
}

// submoduleConnection is the connection that item reads submodules through: that of its own source, as
// long as this is the one its repository was handed out with.
func submoduleConnection(db *gorm.DB, item *models.WorkItem) (*models.VCSConnection, error) {
	source, err := submoduleSource(db, item)
	if err != nil {
		return nil, err
	}
	if item.SubmoduleSourceAttempt != max(item.Attempt, 1) || item.SubmoduleSource != source.handedTo(item, true) {
		return nil, fmt.Errorf("the source is not the one the repository was handed out with: %w", errSubmoduleRefused)
	}
	return source.connection(repository.NewOrganizationScope(db))
}

// submoduleSource is the source that item captures, as it is now. A capture that clones no submodules
// has none.
func submoduleSource(db *gorm.DB, item *models.WorkItem) (captureSource, error) {
	switch {
	case item.Kind == models.WorkItemPlaybookSnapshot && item.PlaybookID != nil:
		var playbook models.AnsiblePlaybook
		if err := db.First(&playbook, "id = ?", *item.PlaybookID).Error; err != nil {
			return captureSource{}, fmt.Errorf("loading playbook: %w", err)
		}
		if playbook.VCSConnectionID == nil || item.PlaybookSnapshotSource != playbook.SnapshotSource() {
			return captureSource{}, fmt.Errorf("the playbook's source changed: %w", errSubmoduleRefused)
		}
		return playbookSource(&playbook), nil
	case item.Kind == models.WorkItemInventoryFileSync && item.InventoryID != nil:
		var inventory models.AnsibleInventory
		if err := db.Select("id", "organization_id", "project_id", "vcs_connection_id", "vcs_repository", "vcs_branch").
			First(&inventory, "id = ?", *item.InventoryID).Error; err != nil {
			return captureSource{}, fmt.Errorf("loading inventory: %w", err)
		}
		if inventory.VCSConnectionID == nil {
			return captureSource{}, fmt.Errorf("the inventory has no VCS connection: %w", errSubmoduleRefused)
		}
		if err := validatedInventoryScope(item, &inventory); err != nil {
			return captureSource{}, err
		}
		return inventorySource(&inventory), nil
	case item.Kind == models.WorkItemConfigurationSnapshot && item.RunID != nil:
		var run models.Run
		if err := db.Preload("Workspace").First(&run, "id = ?", *item.RunID).Error; err != nil {
			return captureSource{}, fmt.Errorf("loading run: %w", err)
		}
		if run.Workspace.VCSConnectionID == nil {
			return captureSource{}, fmt.Errorf("the workspace has no VCS connection: %w", errSubmoduleRefused)
		}
		cv, err := captureVersion(db, &run)
		if errors.Is(err, repository.ErrCaptureLinkChanged) || errors.Is(err, gorm.ErrRecordNotFound) {
			return captureSource{}, errors.Join(errSubmoduleRefused, err)
		}
		if err != nil {
			return captureSource{}, err
		}
		if !captureLinkMatches(cv, &run.Workspace) {
			return captureSource{}, errSubmoduleRefused
		}
		if !capturesSubmodules(cv, &run.Workspace) {
			return captureSource{}, fmt.Errorf("the capture does not include submodules: %w", errSubmoduleRefused)
		}
		return workspaceSource(&run.Workspace), nil
	}
	return captureSource{}, fmt.Errorf("a %s clones no submodules: %w", item.Kind, errSubmoduleRefused)
}

// capturesSubmodules reports whether the capture of cv reads submodules. A version with a tool
// recorded the setting when it was created; any other follows the workspace.
func capturesSubmodules(cv *models.ConfigurationVersion, ws *models.Workspace) bool {
	if cv.PreparationSettings != nil {
		return cv.PreparationSettings.Submodules
	}
	return ws.VCSIngressSubmodules
}

// playbookSource is the source of a playbook that has a VCS connection.
func playbookSource(playbook *models.AnsiblePlaybook) captureSource {
	return captureSource{*playbook.VCSConnectionID, playbook.VCSRepository, playbook.VCSBranch, func(scope *repository.OrganizationScope) (*models.VCSConnection, error) {
		return scope.VCSConnectionForProject(*playbook.VCSConnectionID, playbook.ProjectID)
	}}
}

// inventorySource is the source of an inventory that has a VCS connection.
func inventorySource(inventory *models.AnsibleInventory) captureSource {
	return captureSource{*inventory.VCSConnectionID, inventory.VCSRepository, inventory.VCSBranch, func(scope *repository.OrganizationScope) (*models.VCSConnection, error) {
		return scope.VCSConnectionForInventory(*inventory.VCSConnectionID, inventory.OrganizationID, inventory.ProjectID)
	}}
}

// workspaceSource is the source of a workspace that has a VCS connection.
func workspaceSource(workspace *models.Workspace) captureSource {
	return captureSource{*workspace.VCSConnectionID, workspace.VCSRepository, workspace.VCSBranch, func(scope *repository.OrganizationScope) (*models.VCSConnection, error) {
		return scope.VCSConnectionForProject(*workspace.VCSConnectionID, workspace.ProjectID)
	}}
}
