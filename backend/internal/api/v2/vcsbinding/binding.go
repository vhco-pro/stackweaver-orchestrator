// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package vcsbinding

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

type Attributes struct {
	RepositoryID *string `json:"vcs-repository-id,omitempty"`
	CurrentName  string  `json:"vcs-repository-current,omitempty"`
	Status       string  `json:"vcs-status,omitempty"`
}

func Describe(name string, connection *uuid.UUID, id, current, markedStatus *string) Attributes {
	if name == "" {
		return Attributes{}
	}
	status := cmp.Or(text(markedStatus), "connected")
	if connection == nil {
		status = "detached"
	}
	return Attributes{RepositoryID: id, CurrentName: cmp.Or(text(current), name), Status: status}
}

type ProviderSource interface {
	GetProvider(*models.VCSConnection) (vcs.ProviderService, error)
}

type repositoryLookup interface {
	LookupRepository(context.Context, *models.VCSConnection, string, string) (vcs.Repository, error)
}

// errProviderUnanswered marks a lookup that says nothing about the submitted repository, because the
// provider could not be asked about it.
var errProviderUnanswered = errors.New("the VCS provider did not answer for the repository")

// Resolve verifies a new binding before a handler takes its resource's write lock.
func Resolve(c *gin.Context, providers ProviderSource, conn *models.VCSConnection, name string, supplied *string) (*vcs.RepositoryBinding, bool) {
	binding, err := lookup(c.Request.Context(), providers, conn, name, supplied)
	if errors.Is(err, errProviderUnanswered) {
		if !apierror.WriteVCSRefusal(c, err) {
			logger.Warnf("checking repository %q on VCS connection %s: %v", name, conn.ID, err)
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "The repository identity could not be confirmed.")
		}
		return nil, false
	}
	if err != nil {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs-repository", err.Error())
		return nil, false
	}
	return binding, true
}

func lookup(ctx context.Context, providers ProviderSource, conn *models.VCSConnection, name string, supplied *string) (*vcs.RepositoryBinding, error) {
	binding := &vcs.RepositoryBinding{ConfiguredName: name}
	if providers == nil || conn == nil || name == "" {
		if supplied != nil {
			return nil, vcs.ErrNoRepositoryLookup
		}
		return binding, nil
	}
	// Generic Git links use the path and branch validated by the write handler.
	if conn.Provider == models.VCSProviderGit {
		if supplied != nil {
			return nil, vcs.ErrNoRepositoryLookup
		}
		return binding, nil
	}
	provider, err := providers.GetProvider(conn)
	if err != nil {
		return nil, fmt.Errorf("selecting the repository provider: %w", err)
	}
	resolver, ok := provider.(repositoryLookup)
	if !ok {
		if supplied != nil {
			return nil, vcs.ErrNoRepositoryLookup
		}
		return binding, nil
	}
	owner, repo, ok := vcs.RepositoryParts(conn.Provider, name)
	if !ok || owner == "" || repo == "" {
		return nil, fmt.Errorf("repository %q must be named as owner/name", name)
	}
	found, err := resolver.LookupRepository(ctx, conn, owner, repo)
	if err != nil && !vcs.RepositoryLookupAnswered(err) {
		return nil, fmt.Errorf("%w: %w", errProviderUnanswered, err)
	}
	if err != nil || found.ID == "" || found.FullName == "" {
		return nil, fmt.Errorf("the VCS connection could not resolve repository %q", name)
	}
	accountName, err := vcs.RepositoryAccountName(ctx, provider, conn)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProviderUnanswered, err)
	}
	if !vcs.RepositoryInAccount(conn, accountName, found.FullName) {
		return nil, fmt.Errorf("repository %q is outside the connected account", name)
	}
	if supplied != nil && *supplied != found.ID {
		return nil, fmt.Errorf("the repository ID does not match %q on this connection", name)
	}
	binding.ID = &found.ID
	if found.FullName != name {
		binding.CurrentName = &found.FullName
	}
	return binding, nil
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
