// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/gitcredential"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gorm.io/gorm"
)

// RepositoryTokenMinter mints a token limited to one repository with read-only contents from a
// GitHub App connection; the VCS provider registry is one.
type RepositoryTokenMinter interface {
	RepositoryToken(ctx context.Context, conn *models.VCSConnection, repoPath string) (string, error)
}

// SetRepositoryTokenMinter replaces the minter the git credential broker uses (tests).
func (h *RunnerAgentHandler) SetRepositoryTokenMinter(m RepositoryTokenMinter) { h.tokenMinter = m }

func (h *RunnerAgentHandler) repositoryTokenMinter() RepositoryTokenMinter {
	if h.tokenMinter != nil {
		return h.tokenMinter
	}
	if h.vcsRegistry != nil {
		return h.vcsRegistry
	}
	return nil
}

// GitCredentialBrokerRequest is what the executor forwards from Git: the protocol, host and path of
// one repository fetch.
type GitCredentialBrokerRequest struct {
	Protocol string `json:"protocol" binding:"required"`
	Host     string `json:"host" binding:"required"`
	Path     string `json:"path" binding:"required"`
}

// gitCredentialRun loads and authorizes the run a broker request names, and refuses an Ansible job,
// a finished run or another launcher's run.
func (h *RunnerAgentHandler) gitCredentialRun(c *gin.Context) (*models.Run, bool) {
	var run models.Run
	if err := h.db.WithContext(c.Request.Context()).Omit("PlanOutput").Preload("Workspace.Project").First(&run, "id = ?", c.Param("id")).Error; err != nil {
		writeRunnerJobReadError(c, err)
		return nil, false
	}
	if !h.authorizeRunnerForRun(c, &run, true) {
		return nil, false
	}
	// A guarded apply prepares without any credential (tofuexec/mutation.go): it gets none here either.
	if run.Status == models.RunStatusApplying && h.mutationAuthority != nil {
		c.JSON(http.StatusConflict, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialWindowClosed})
		return nil, false
	}
	if run.Status != models.RunStatusPlanning && run.Status != models.RunStatusApplying {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", "the run's claiming phase has ended")
		return nil, false
	}
	return &run, true
}

func gitCredentialAttempt(run *models.Run) int { return max(run.Attempt, 1) }

// GitCredential handles POST /api/v2/runner/jobs/:id/git-credential: it answers the credential granted
// to the run's workspace that serves one repository fetch of tofu init, or no-grant. The secret is in
// the body only and is never logged.
func (h *RunnerAgentHandler) GitCredential(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var req GitCredentialBrokerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "protocol, host and path are required")
		return
	}
	run, ok := h.gitCredentialRun(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	repo := repository.NewGitCredentialRepository(h.db)
	if !h.jobIsolated(ctx, run) {
		c.JSON(http.StatusNotFound, runnercontract.GitCredentialAnswer{
			Reason: runnercontract.GitCredentialLauncherShared,
			Detail: "this launcher runs several in-process jobs at once; Git credentials need the container or Kubernetes driver, or one job at a time",
		})
		return
	}
	closed, err := repo.WindowClosed(ctx, run.ID, gitCredentialAttempt(run))
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "reading the Git credential window")
		return
	}
	if closed {
		c.JSON(http.StatusConflict, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialWindowClosed})
		return
	}
	r, err := gitcredential.NormalizeRequest(req.Protocol, req.Host, req.Path)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return
	}
	orgID := run.Workspace.Project.OrganizationID
	granted, err := repo.GrantedToWorkspace(ctx, orgID, run.Workspace.ProjectID, run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "reading the workspace's Git credentials")
		return
	}
	chosen, ok := gitcredential.Select(r, granted)
	if !ok {
		c.JSON(http.StatusNotFound, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialNoGrant})
		return
	}
	answer, refused := h.gitCredentialAnswer(ctx, r, &chosen.Credential, run.Workspace.ProjectID)
	if refused != "" {
		c.JSON(http.StatusNotFound, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialNoGrant, Name: chosen.Credential.Name, Detail: refused})
		return
	}
	var entries []repository.JobSecretEntry
	for _, secret := range []string{answer.Password, answer.PrivateKey} {
		if secret != "" {
			entries = append(entries, repository.JobSecretEntry{Name: answer.Name, Value: secret, Class: repository.JobSecret})
		}
	}
	held := holdResponse(c)
	ok = h.finalizeHandout(c, orgID, h.lockActiveRun(c, run, "UPDATE"), func(tx *gorm.DB) error {
		repo := repository.NewGitCredentialRepository(tx)
		closed, err := repo.WindowClosed(ctx, run.ID, gitCredentialAttempt(run))
		if err != nil {
			return err
		}
		if closed {
			c.JSON(http.StatusConflict, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialWindowClosed})
			return errHandoutRefused
		}
		granted, err := repo.GrantedToWorkspace(ctx, orgID, run.Workspace.ProjectID, run.WorkspaceID)
		if err != nil {
			return err
		}
		current, allowed := gitcredential.Select(r, granted)
		if !allowed {
			c.JSON(http.StatusNotFound, runnercontract.GitCredentialAnswer{Reason: runnercontract.GitCredentialNoGrant})
			return errHandoutRefused
		}
		if current.Credential.ID != chosen.Credential.ID ||
			!current.Credential.UpdatedAt.Equal(chosen.Credential.UpdatedAt) ||
			chosen.Credential.VCSConnectionID != nil && (current.Credential.VCSConnectionID == nil ||
				*current.Credential.VCSConnectionID != *chosen.Credential.VCSConnectionID) {
			jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Service Unavailable")
			return errHandoutRefused
		}
		return repository.AppendRunSecretRecord(tx, h.cryptoService, run.ID, recordPhase(run), false, entries)
	})
	switch {
	case ok:
		held.discard()
		c.JSON(http.StatusOK, answer)
	case held.Status() == http.StatusInternalServerError:
		held.discard()
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Service Unavailable")
	default:
		held.release()
	}
}

// gitCredentialAnswer resolves the chosen credential's secret, minting for a github-app credential.
// A refusal is returned as a reason the run log can show; it never falls back to a broader token.
func (h *RunnerAgentHandler) gitCredentialAnswer(ctx context.Context, r gitcredential.Request, cred *models.GitCredential, projectID uuid.UUID) (runnercontract.GitCredentialAnswer, string) {
	answer := runnercontract.GitCredentialAnswer{Name: cred.Name}
	switch cred.Kind {
	case models.GitCredentialKindGitHubApp:
		repoPath, err := gitcredential.GitHubRepository(r.Path)
		if err != nil {
			return answer, "the path does not name a GitHub repository"
		}
		if cred.VCSConnectionID == nil {
			return answer, "the credential names no VCS connection"
		}
		scope := repository.NewOrganizationScope(h.db).WithContext(ctx)
		var conn *models.VCSConnection
		var lookupErr error
		if cred.Global {
			conn, lookupErr = scope.VCSConnection(*cred.VCSConnectionID, cred.OrganizationID)
		} else {
			conn, lookupErr = scope.VCSConnectionForInventory(*cred.VCSConnectionID, cred.OrganizationID, &projectID)
		}
		if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			return answer, repository.ErrVCSConnectionUnavailable.Error()
		}
		if lookupErr != nil || !conn.Narrowable() {
			return answer, "the credential's GitHub App connection is gone or cannot mint a repository token"
		}
		minter := h.repositoryTokenMinter()
		if minter == nil {
			return answer, "GitHub App minting is not configured"
		}
		token, err := minter.RepositoryToken(ctx, conn, repoPath)
		if err != nil {
			logger.Warnf("GitHub refused a token for credential %s", cred.ID)
			return answer, "GitHub refused a token for this repository; the App installation may not cover it"
		}
		answer.Username, answer.Password = "x-access-token", token
	case models.GitCredentialKindHTTPSToken:
		secret, err := h.decryptGitSecret(cred)
		if err != nil {
			return answer, "the stored token could not be read"
		}
		answer.Username, answer.Password = cred.Username, secret
	case models.GitCredentialKindSSHKey:
		secret, err := h.decryptGitSecret(cred)
		if err != nil {
			return answer, "the stored key could not be read"
		}
		answer.PrivateKey, answer.KnownHosts = secret, cred.KnownHosts
	default:
		return answer, "unknown credential kind"
	}
	return answer, ""
}

func (h *RunnerAgentHandler) decryptGitSecret(cred *models.GitCredential) (string, error) {
	if h.variableService == nil {
		return "", errors.New("no cipher configured")
	}
	return h.variableService.Decrypt(cred.EncryptedSecret)
}

// CloseGitCredentialWindow handles DELETE /api/v2/runner/jobs/:id/git-credential: after it, the API
// serves this job attempt no Git credential. Closing again is a no-op.
func (h *RunnerAgentHandler) CloseGitCredentialWindow(c *gin.Context) {
	run, ok := h.gitCredentialRun(c)
	if !ok {
		return
	}
	orgID := run.Workspace.Project.OrganizationID
	if h.finalizeHandout(c, orgID, h.lockActiveRun(c, run, "UPDATE"), func(tx *gorm.DB) error {
		return repository.NewGitCredentialRepository(tx).CloseWindow(c.Request.Context(), run.ID, gitCredentialAttempt(run))
	}) {
		c.Status(http.StatusNoContent)
	}
}

// jobIsolated reports whether no other job can reach the run's job: its launcher places jobs in
// their own container or pod, or runs in-process one job at a time.
func (h *RunnerAgentHandler) jobIsolated(ctx context.Context, run *models.Run) bool {
	if run.RunnerID == nil {
		return false
	}
	var runner models.Runner
	if err := h.db.WithContext(ctx).Select("id", "driver", "max_concurrent_jobs").First(&runner, "id = ?", *run.RunnerID).Error; err != nil {
		return false
	}
	switch runner.Driver {
	case runnercontract.DriverContainer, runnercontract.DriverKubernetes:
		return true
	case runnercontract.DriverInProcess:
		return runner.MaxConcurrentJobs == 1
	}
	return false
}
