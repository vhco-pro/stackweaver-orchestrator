// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package apierror centralizes JSON:API error responses so internal error text never leaks to
// clients. Several handlers used to put a raw err.Error() (SQL text, file paths, upstream host
// names) straight into the response `detail` on a 500 (AUD-063); Internal logs the real error
// server-side and returns only a generic, operator-authored message to the caller.
package apierror

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// Internal logs err with the given context and replies with a JSON:API 500 whose `detail` is the
// caller-supplied publicMessage only - never the underlying error. Use for any server-side failure
// (DB, storage, upstream) where the cause is not safe to expose.
func Internal(c *gin.Context, publicMessage string, err error) {
	logger.Errorf("%s: %v", publicMessage, err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", publicMessage)
}

// ProjectNotFound writes the refusal when a project's deletion wins a race with a child write.
func ProjectNotFound(c *gin.Context, err error) bool {
	if !errors.Is(err, repository.ErrLiveProjectNotFound) {
		return false
	}
	jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
	return true
}

// TombstoneConflict writes the refusal when work, a lock or managed infrastructure prevents a delete or restore.
func TombstoneConflict(c *gin.Context, err error) bool {
	var work *repository.TombstoneWorkError
	var locked *repository.TombstoneLockError
	var infrastructure *repository.TombstoneInfrastructureError
	if errors.Is(err, repository.ErrDefaultProjectDelete) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The organization's default project cannot be deleted.")
		return true
	}
	if errors.As(err, &work) || errors.As(err, &locked) || errors.As(err, &infrastructure) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", err.Error())
		return true
	}
	return StateMutationConflict(c, err)
}

// StateMutationConflict writes the stable refusal for a fenced workspace, for a conflicting state, or for a
// settings edit that another write overtook.
func StateMutationConflict(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, repository.ErrStateLineageMismatch):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", repository.ErrStateLineageMismatch.Error())
	case errors.Is(err, repository.ErrStateMD5Mismatch):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", repository.ErrStateMD5Mismatch.Error())
	case errors.Is(err, repository.ErrStateRecoveryPending):
		c.Header("Cache-Control", "private, no-store")
		jsonapi.WriteCodedError(c, http.StatusConflict, "state_recovery_pending", "Conflict", "The workspace is pending state recovery.")
	case errors.Is(err, repository.ErrWorkspaceMutationBusy):
		c.Header("Cache-Control", "private, no-store")
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeWorkspaceStateBusy, "Conflict", "A workspace state operation is already in progress.")
	case errors.Is(err, repository.ErrExternallyManaged):
		jsonapi.WriteCodedError(c, http.StatusConflict, "edit_conflict", "Conflict", "The Kubernetes settings are declared outside Stackweaver. Change them where they are declared.")
	case errors.Is(err, repository.ErrEditConflict):
		jsonapi.WriteCodedError(c, http.StatusConflict, "edit_conflict", "Conflict", "Another request changed these settings at the same moment. This request saved no changes. Read the current settings before retrying.")
	default:
		return false
	}
	return true
}
