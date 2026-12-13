// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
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
