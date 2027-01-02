// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const maxComparisonCompletionBytes = 2 << 20

const comparisonHandoutRefusal = "The comparison no longer has access to its repository."

// comparisonArtifacts checks the current links and resource scope before reading the credential.
func (h *RunnerAgentHandler) comparisonArtifacts(ctx context.Context, item *models.WorkItem, gate *handoutGate, art *runnercontract.WorkItemArtifacts) error {
	capture, err := repository.NewVCSPollRepository(h.db).Comparisons().LoadComparisonCapture(ctx, item, false)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return userRefusal{text: comparisonHandoutRefusal, cause: ansible.ErrInvalidInput}
	}
	if err != nil {
		return fmt.Errorf("loading the comparison's repository: %w", err)
	}
	gate.comparison = capture
	// The guarded comparison can cover multiple projects. LoadComparisonCapture
	// checked that at least one candidate may use this Generic Git connection.
	conn, err := repository.NewVCSConnectionRepository(h.db).GetInOrganization(ctx, capture.ConnectionID, item.OrganizationID)
	if err != nil {
		return err
	}
	art.Clone, err = h.cloneSource(ctx, item, gate, conn, capture.Repository, capture.Branch)
	if err != nil {
		return err
	}
	art.Comparison = &runnercontract.ComparisonRequest{BaseCommit: capture.BaseCommit, HeadCommit: capture.HeadCommit}
	return nil
}

// lockComparisonConnection orders handout before or after a connection deletion or scope change.
func lockComparisonConnection(tx *gorm.DB, item *models.WorkItem, capture *repository.ComparisonCapture) error {
	var key struct{ ID uuid.UUID }
	return tx.Model(&models.VCSConnection{}).Select("id").Clauses(clause.Locking{Strength: "SHARE"}).Take(&key,
		"id = ? AND organization_id = ? AND provider = ?", capture.ConnectionID, item.OrganizationID, models.VCSProviderGit).Error
}

// bindCompletion gives comparison reports a small bounded read. The job token must name the same
// item before the caller can learn which limit applies.
func (h *RunnerAgentHandler) bindCompletion(c *gin.Context, id string, req *JobCompleteRequest) bool {
	if isWorkItem(id) && h.db != nil {
		principal, jobToken := callingJob(c)
		if jobToken && (principal.JobID != id || principal.Kind != models.JobTypeWorkItem) {
			writeRunnerForbidden(c, "this job token is for a different job")
			return false
		}
		var item models.WorkItem
		err := h.db.WithContext(c.Request.Context()).
			Select("id", "kind", "status", "organization_id", "agent_pool_id", "runner_id", "attempt").
			Take(&item, "id = ?", id).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return false
		}
		if item.Kind == models.WorkItemRepositoryComparison {
			if jobToken {
				if !h.authorizeRunnerForWorkItem(c, &item, true) {
					return false
				}
			} else if runner, ok := callingRunner(c); !ok || !runner.IsHosted() {
				writeRunnerForbidden(c, "comparison captures require hosted capacity")
				return false
			}
			return readComparisonCompletion(c, req, jobToken)
		}
	}
	return readCompletion(c, req)
}

// readCompletion reads the whole body, so nothing is stored from a report that goes on after its end,
// is over the limit or never arrived in full.
func readCompletion(c *gin.Context, req *JobCompleteRequest) bool {
	decoder := json.NewDecoder(c.Request.Body)
	err := decoder.Decode(req)
	if err == nil {
		if _, err = decoder.Token(); errors.Is(err, io.EOF) {
			err = binding.Validator.ValidateStruct(req)
		} else if err == nil {
			err = errors.New("the completion goes on after its end")
		}
	}
	if err == nil {
		return true
	}
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		jsonapi.WriteCodedError(c, http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge, "Request Entity Too Large", "the completion exceeds the size limit")
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.Header("Retry-After", "5")
		jsonapi.WriteCodedError(c, http.StatusServiceUnavailable, runnercontract.ErrorCodeReportTooSlow, "Service Unavailable", "The report arrived too slowly.")
		return false
	}
	jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
	return false
}

func readComparisonCompletion(c *gin.Context, req *JobCompleteRequest, jobToken bool) bool {
	tooLarge := func() bool {
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", "the completion exceeds the size limit")
		return false
	}
	if c.Request.ContentLength > maxComparisonCompletionBytes {
		return tooLarge()
	}
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, maxComparisonCompletionBytes+1))
	if len(data) > maxComparisonCompletionBytes {
		return tooLarge()
	}
	wire := struct {
		*JobCompleteRequest
		WorkResult json.RawMessage `json:"work_result"`
	}{JobCompleteRequest: req}
	if err != nil || json.Unmarshal(data, &wire) != nil || req.RunnerID == "" || req.Status == "" {
		jsonapi.WriteErrorNoDetail(c, http.StatusBadRequest, "Invalid completion")
		return false
	}
	var result struct {
		Comparison *runnercontract.ComparisonReport `json:"comparison"`
	}
	if len(wire.WorkResult) != 0 && string(wire.WorkResult) != "null" {
		if utf8.Valid(data) && json.Unmarshal(wire.WorkResult, &result) == nil {
			req.WorkResult = &runnercontract.WorkResult{Comparison: result.Comparison}
		} else if !jobToken {
			// A launcher may report an unplaced or failed start, with no executor result.
			req.WorkResult = &runnercontract.WorkResult{}
		}
	}
	return true
}

func comparisonDecision(status string, result *runnercontract.WorkResult) runnercontract.ComparisonReport {
	if status != models.WorkItemStatusCompleted {
		return runnercontract.ComparisonReport{Result: models.VCSComparisonUnknown, Reason: "failed"}
	}
	invalid := runnercontract.ComparisonReport{Result: models.VCSComparisonUnknown, Reason: "invalid_report"}
	if result == nil || result.Comparison == nil {
		return invalid
	}
	report := *result.Comparison
	switch report.Result {
	case models.VCSComparisonUnknown:
		if report.Paths != nil || !comparisonReason(report.Reason) {
			return invalid
		}
	case models.VCSComparisonComplete:
		if report.Reason != "" || report.Paths == nil || len(report.Paths) > runnercontract.ComparisonMaxPaths {
			return invalid
		}
		total := 0
		for _, path := range report.Paths {
			total += len(path)
			if path == "" || len(path) > runnercontract.ComparisonMaxPathBytes || strings.ContainsRune(path, 0) || total > runnercontract.ComparisonMaxListBytes {
				return invalid
			}
		}
	default:
		return invalid
	}
	report.Author = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, report.Author)
	if len(report.Author) > runnercontract.ComparisonMaxAuthorBytes {
		end := runnercontract.ComparisonMaxAuthorBytes
		for !utf8.RuneStart(report.Author[end]) {
			end--
		}
		report.Author = report.Author[:end]
	}
	return report
}

func comparisonReason(reason string) bool {
	switch reason {
	case "head_not_found", "base_not_reachable", "submodule_changed", "unrepresentable_path",
		"too_many_files", "too_large", "timeout",
		models.VCSErrorAuth, models.VCSErrorRateLimited, models.VCSErrorNotFound, models.VCSErrorServer, models.VCSErrorNetwork,
		models.VCSErrorHostKey, models.VCSErrorCertificate, models.VCSErrorAddressRefused:
		return true
	default:
		return false
	}
}

// completeComparison locks the decision after the already locked work item and settles both in
// the completion transaction. The executor's free-form error and unrelated work result stay out.
func (h *RunnerAgentHandler) completeComparison(c *gin.Context, item *models.WorkItem, status string, req JobCompleteRequest) error {
	runner, ok := callingRunner(c)
	if !ok || !runner.IsHosted() {
		writeRunnerForbidden(c, "comparison captures require hosted capacity")
		return errCompletionAnswered
	}
	report := comparisonDecision(status, req.WorkResult)
	decided := time.Now()
	res := h.db.Model(&models.VCSComparison{}).
		Where("id = ? AND organization_id = ? AND work_item_id = ? AND status = ?", item.ComparisonID, item.OrganizationID, item.ID, models.VCSComparisonPending).
		Select("status", "result", "reason", "paths", "author", "decided_at").
		Updates(&models.VCSComparison{
			Status: models.VCSComparisonDecided, Result: report.Result,
			Reason: report.Reason, Paths: report.Paths, Author: report.Author, DecidedAt: &decided,
		})
	if res.Error != nil {
		return fmt.Errorf("deciding the comparison: %w", res.Error)
	}
	if res.RowsAffected != 1 {
		return refuseCompletedClaim(c)
	}
	finished, err := repository.NewWorkItemRepository(h.db).FinishAttempt(item.ID, item.RunnerID, item.Attempt, status, report.Reason)
	if err != nil {
		return fmt.Errorf("ending the comparison work item: %w", err)
	}
	if !finished {
		return refuseCompletedClaim(c)
	}
	return nil
}
