// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

const (
	// MaxModuleUploadBytes bounds the request that publishes a module version.
	MaxModuleUploadBytes = 100 << 20
	// MaxProviderUploadBytes bounds the request that publishes a provider platform.
	MaxProviderUploadBytes = 1 << 30
	// maxChecksumFileBytes bounds a provider's SHA256SUMS and its signature, which are read into
	// memory.
	maxChecksumFileBytes = 1 << 20
)

// parseRegistryUpload reads a publish request's form. The fields and files are read from it
// afterwards, where a body cut off at its limit would only look like a missing field. It writes the
// error response and returns false for one, and for a body that breaks off after the form.
func parseRegistryUpload(c *gin.Context) bool {
	_, err := c.MultipartForm()
	complete := err == nil
	if complete {
		// The form reader stops at the form's end, and what follows it counts towards the limit too.
		_, err = io.Copy(io.Discard, c.Request.Body)
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) || errors.Is(err, multipart.ErrMessageTooLarge) {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, http.StatusText(http.StatusRequestEntityTooLarge), "the upload exceeds the size limit")
		return false
	}
	if complete && err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, http.StatusText(http.StatusBadRequest), "the upload ended before it was complete")
		return false
	}
	return true
}
