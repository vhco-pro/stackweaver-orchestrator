// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/services/state"
)

func StatePublication(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, state.ErrPublicationSize):
		jsonapi.WriteCodedError(c, http.StatusRequestEntityTooLarge, "state_publication_size", "State too large", "The state exceeds its qualified publication profile.")
	case errors.Is(err, state.ErrPublicationCapacity):
		c.Header("Retry-After", "1")
		jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, "state_publication_busy", "State publication busy", "State publication capacity is temporarily unavailable.")
	case errors.Is(err, state.ErrPublicationUnqualified):
		jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, "state_publication_unqualified", "State publication unavailable", "The required state publication profile is not ready.")
	default:
		return false
	}
	return true
}

const CheckEncryptionKey = "Ask your administrator to check ENCRYPTION_KEY before re-entering any values or uploading state."

const UnreadableStateDetail = "The state cannot be opened with this installation's encryption key. " + CheckEncryptionKey

// StateUnreadable answers when the installation cannot decrypt the requested state.
func StateUnreadable(c *gin.Context, err error) bool {
	if !errors.Is(err, state.ErrUnreadableState) {
		return false
	}
	logger.Warnf("Opening state: %v", err)
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", UnreadableStateDetail)
	return true
}

const RestoreObject = "Ask your administrator to restore it from the object storage backup."

const MissingStateDetail = "The state object is missing. " + RestoreObject

// StateMissing answers only after storage confirms that the version's object is absent.
func StateMissing(c *gin.Context, err error) bool {
	var missing *state.MissingObjectError
	if !errors.As(err, &missing) {
		return false
	}
	logger.Warnf("Missing state object for workspace %s, key %q", missing.WorkspaceID, missing.Key)
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", MissingStateDetail)
	return true
}
