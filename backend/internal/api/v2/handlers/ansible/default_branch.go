// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	vcs "github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"gorm.io/gorm"
)

// leavesBranchToDefault reports whether an update leaves the branch to the repository's default:
// it sends an empty branch, or it changes the repository and sends no branch. A branch the
// caller names is never replaced, and an update that keeps the repository keeps the branch.
func leavesBranchToDefault(storedRepository string, repository, branch *string) bool {
	if branch != nil {
		return *branch == ""
	}
	return repository != nil && *repository != storedRepository
}

type defaultBranchBinding struct {
	db       *gorm.DB
	resource any
	id       uuid.UUID
	binding  vcs.RepositoryBinding
}

// defaultBranchForWrite returns the default branch and the repository name used to read it.
// The branch is stored on the row, since push deliveries match rows by their stored branch (#1608).
//
// When the provider cannot be asked (no connection, a provider without a repository lookup, a
// host that does not answer, a repository without a default branch) it writes a 422 that asks for
// the branch attribute and returns false. It never answers a guessed name.
func defaultBranchForWrite(c *gin.Context, providers providerSource, conn *models.VCSConnection, repository string, tracked *defaultBranchBinding) (branch, name string, ok bool) {
	refuse := func(reason string) (string, string, bool) {
		logger.Warnf("Default branch of %s: %s", repository, reason)
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", fmt.Sprintf(
			"The default branch of %s could not be read from its VCS provider. Set vcs-branch to the branch to use.", repository))
		return "", "", false
	}
	if conn != nil && conn.Provider == models.VCSProviderGit {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Git Source", "Enter an explicit Git branch name.")
		return "", "", false
	}
	if conn == nil || providers == nil {
		return refuse("no VCS connection to ask")
	}
	provider, err := providers.GetProvider(conn)
	if err != nil {
		return refuse(err.Error())
	}
	ctx := c.Request.Context()
	name = repository
	if tracked != nil {
		name, err = vcs.CheckRepositoryIdentity(ctx, tracked.db, provider, conn, tracked.resource, tracked.id, tracked.binding)
		if err != nil {
			return refuse(err.Error())
		}
	}
	branch, err = vcs.RepositoryDefaultBranch(ctx, provider, conn, name)
	if err != nil {
		return refuse(err.Error())
	}
	// The branch is stored like one the caller sends, so it must fit the same column.
	if refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{}, ansible.SentValue{Attribute: "vcs-branch", Value: &branch}, ansible.SentValue{})); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "vcs-branch", fmt.Sprintf(
			"The default branch of %s is longer than 255 characters. Set vcs-branch to the branch to use.", repository))
		return "", "", false
	}
	return branch, name, true
}

func validateGitSource(c *gin.Context, conn *models.VCSConnection, repository, branch string) bool {
	if conn != nil && conn.Provider == models.VCSProviderGit {
		if err := gitremote.CheckTrackedBranch(repository, branch); err != nil {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Git Source", err.Error())
			return false
		}
	}
	return true
}
