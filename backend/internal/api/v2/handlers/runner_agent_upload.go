// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
)

var runnerArtifactUpload = uploadLimits{
	bytesPerWindow: 256 << 10,
	window:         30 * time.Second,
	total:          5 * time.Minute,
}

type uploadLimits struct {
	bytesPerWindow int
	window         time.Duration
	total          time.Duration
}

// start replaces the ordinary server deadlines for an admitted upload. The
// request context also bounds storage and database work. The response has a
// minute beyond that deadline so the client can get an answer after a timeout.
func (limits uploadLimits) start(c *gin.Context) context.CancelFunc {
	ctx, cancel := context.WithTimeout(c.Request.Context(), limits.total)
	deadline, _ := ctx.Deadline()
	control := http.NewResponseController(c.Writer)
	if err := control.SetWriteDeadline(deadline.Add(time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Warnf("setting the upload write deadline: %v", err)
	}
	c.Request = c.Request.WithContext(ctx)
	c.Request.Body = &pacedUploadBody{
		ReadCloser: c.Request.Body,
		ctx:        ctx,
		control:    control,
		deadline:   deadline,
		limits:     limits,
	}
	return cancel
}

type pacedUploadBody struct {
	io.ReadCloser
	ctx       context.Context
	control   *http.ResponseController
	deadline  time.Time
	limits    uploadLimits
	remaining int
	eof       bool
}

func (b *pacedUploadBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if b.eof {
		return 0, io.EOF
	}
	// Partial reads leave the deadline in place. Only a full window of
	// bytes buys more time. The body may end with a shorter final window.
	if b.remaining == 0 {
		by := time.Now().Add(b.limits.window)
		if b.deadline.Before(by) {
			by = b.deadline
		}
		b.setReadDeadline(by)
		b.remaining = b.limits.bytesPerWindow
	}
	n, err := b.ReadCloser.Read(p[:min(len(p), b.remaining)])
	b.remaining -= n
	if err == io.EOF {
		// Further reads must leave the connection free to detect disconnects.
		// Storage and database work are still bounded by the request context.
		b.eof = true
		b.setReadDeadline(time.Time{})
	}
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, err
}

func (b *pacedUploadBody) setReadDeadline(by time.Time) {
	if err := b.control.SetReadDeadline(by); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Warnf("setting the upload read deadline: %v", err)
	}
}
