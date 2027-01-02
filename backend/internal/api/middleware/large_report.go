// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	// LargeReportBytes is the size from which a job's report takes the one place for large reports. It
	// is also the most a launcher may report with its own key.
	LargeReportBytes = 4 << 20
	// reportMemoryShare is the part of the process's memory limit a plan's report may be large. A plan
	// takes about 25 times its report while it is stored, and the process needs room for its other work.
	reportMemoryShare = 32
	// reportReturn is how long the place is kept for an organization whose report was sent away: the
	// Retry-After it got and some time to act on it.
	reportReturn = 8 * time.Second
	// reportStoreTime is how long a large report may take from its admission to its answer. It is as
	// long as the executor waits.
	reportStoreTime = 2 * time.Minute
)

// reportTimes bounds how long one report can keep others waiting.
type reportTimes struct {
	// wait is how long a large report waits for the place, without its body, before its sender is asked
	// to come back. The executor sends the body unasked after five seconds.
	wait time.Duration
	// stall is how long the body may stand still, and body how long it may take in all.
	stall, body time.Duration
}

// ReportLimit is the largest plan report a process with this memory limit takes, and at most most.
// Without a memory limit it is most.
func ReportLimit(memory, most int64) int64 {
	if memory <= 0 {
		return most
	}
	return min(max(memory/reportMemoryShare, LargeReportBytes), most)
}

// LargeReports keeps the reports of finished jobs within the process's memory limit. It refuses a
// plan over ReportLimit before its body is read and lets one large report in at a time, the
// organizations in turn. Only a job's own token can send a large one.
func LargeReports(memory, most int64) gin.HandlerFunc {
	return largeReports(memory, most, reportTimes{wait: 3 * time.Second, stall: 5 * time.Second, body: 30 * time.Second})
}

func largeReports(memory, most int64, times reportTimes) gin.HandlerFunc {
	planLimit := ReportLimit(memory, most)
	place := reportPlace{freed: make(chan struct{}), asked: map[uuid.UUID]time.Time{}}
	return func(c *gin.Context) {
		size := c.Request.ContentLength
		_, job := c.Get(JobPrincipalKey)
		plan := job && c.GetHeader(runnercontract.PlanReportHeader) != ""
		limit := most
		switch {
		case !job:
			limit = LargeReportBytes
		case plan:
			limit = planLimit
		}
		if size > limit {
			detail := fmt.Sprintf("The report is %.1f MiB and this installation accepts %.1f MiB.", mebibytes(size), mebibytes(limit))
			if plan && memory > 0 && size <= most {
				detail += fmt.Sprintf(" The API's memory limit is %.0f MiB, and this report needs one of at least %.0f MiB.",
					mebibytes(memory), math.Ceil(mebibytes(size)*reportMemoryShare))
			}
			jsonapi.WriteCodedError(c, http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge, "Payload Too Large", detail)
			c.Abort()
			return
		}
		if size < 0 {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		// A body of unknown size takes the place too.
		if !job || size >= 0 && size < LargeReportBytes {
			c.Next()
			return
		}
		if !place.take(c.Request.Context(), reportingOrganization(c), times.wait) {
			if c.Request.Context().Err() == nil {
				c.Header("Retry-After", "5")
				jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, runnercontract.ErrorCodeReportBusy, "Service Unavailable", "The API is storing another large report. Send this one again shortly.")
			}
			c.Abort()
			return
		}
		defer func() {
			// The next large report needs the memory this one leaves behind.
			debug.FreeOSMemory()
			place.leave()
		}()
		conn := http.NewResponseController(c.Writer)
		_ = conn.SetWriteDeadline(time.Now().Add(reportStoreTime))
		c.Request.Body = &steadyBody{ReadCloser: c.Request.Body, conn: conn, stall: times.stall, until: time.Now().Add(times.body)}
		c.Next()
	}
}

// reportingOrganization is the organization whose job token the request carries.
func reportingOrganization(c *gin.Context) uuid.UUID {
	value, _ := c.Get("api_key")
	if key, ok := value.(*models.APIKey); ok && key != nil && key.OrganizationID != nil {
		return *key.OrganizationID
	}
	return uuid.Nil
}

// reportPlace is the one place for large reports.
type reportPlace struct {
	mu    sync.Mutex
	held  bool
	last  uuid.UUID               // the organization that had the place last
	asked map[uuid.UUID]time.Time // the organizations that want it, and until when that counts
	freed chan struct{}           // closed when the place is given back
}

// take waits for the place. The organization that had it last does not get it again while another one
// wants it.
func (p *reportPlace) take(ctx context.Context, organization uuid.UUID, wait time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		p.mu.Lock()
		if !p.held && (organization != p.last || !p.othersWant(organization)) {
			p.held, p.last = true, organization
			delete(p.asked, organization)
			p.mu.Unlock()
			return true
		}
		p.asked[organization] = time.Now().Add(wait + reportReturn)
		freed := p.freed
		p.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		}
	}
}

func (p *reportPlace) othersWant(organization uuid.UUID) bool {
	now, others := time.Now(), false
	for other, until := range p.asked {
		if now.After(until) {
			delete(p.asked, other)
		} else if other != organization {
			others = true
		}
	}
	return others
}

func (p *reportPlace) leave() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.held = false
	close(p.freed)
	p.freed = make(chan struct{})
}

// steadyBody ends a body that stands still for stall or has not arrived by until.
type steadyBody struct {
	io.ReadCloser
	conn  *http.ResponseController
	stall time.Duration
	until time.Time
}

func (b *steadyBody) Read(p []byte) (int, error) {
	deadline := time.Now().Add(b.stall)
	if deadline.After(b.until) {
		deadline = b.until
	}
	_ = b.conn.SetReadDeadline(deadline)
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		// What is left of the deadline would end the request while the report is stored.
		_ = b.conn.SetReadDeadline(time.Time{})
	}
	return n, err //nolint:wrapcheck // an io.Reader passes its reader's errors on
}

func mebibytes(n int64) float64 { return float64(n) / (1 << 20) }
