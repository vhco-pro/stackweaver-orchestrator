// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package download sends stored files to API clients.
package download

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
)

// Stream sends src to the client as the body of the answer. When src fails before its end, Stream
// panics with http.ErrAbortHandler, which makes the server close the connection: the length is not
// announced, so an answer that ended normally would pass for the whole file. what names the file in
// the log.
func Stream(c *gin.Context, what string, src io.Reader) {
	if _, err := io.Copy(c.Writer, src); err != nil {
		logger.Warnf("Failed to stream %s: %v", what, err)
		panic(http.ErrAbortHandler)
	}
}
