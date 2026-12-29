// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

const (
	// MaxKeptStateBytes is the largest state the kept-state route takes: twice the largest state that
	// can become current.
	MaxKeptStateBytes = models.MaxKeptStateBytes
)

// How long a kept-state upload may take, and how long one part of it. The whole upload has the time
// a large state needs on a slow link; each part must arrive within keptStatePartTime, so a body that
// stalls gives its room back long before that. Variables so that a test can shorten them.
var (
	keptStateUploadTime = models.KeptStateUploadTime
	keptStatePartTime   = 5 * time.Minute
)

// KeptStateResponse answers a kept-state upload with the ID of the kept state. Stored says instead that
// nothing was kept, because the attempt's earlier state upload with these bytes is a state version.
type KeptStateResponse struct {
	ID     string `json:"id,omitempty"`
	Stored bool   `json:"stored,omitempty"`
}

// KeepState takes a state an apply left that the API will not make the workspace's current state, and
// keeps it for a person to recover. The bytes are never read as a state: they are stored as sealed
// parts as they arrive, and their SHA-256 proves that all of them arrived in order.
// POST /api/v2/runner/jobs/:id/kept-state
func (h *RunnerAgentHandler) KeepState(c *gin.Context) {
	ctx := c.Request.Context()
	runID := c.Param("id")
	if !strings.HasPrefix(runID, "run-") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "valid run ID required")
		return
	}
	var run models.Run
	if err := h.db.WithContext(ctx).First(&run, "id = ?", runID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Run not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return
	}
	principal, isJob := callingJob(c)
	if !isJob {
		writeRunnerForbidden(c, "this route takes a job token")
		return
	}
	digest, err := hex.DecodeString(c.GetHeader(runnercontract.StateDigestHeader))
	if err != nil || len(digest) != sha256.Size {
		jsonapi.WriteCodedError(c, http.StatusBadRequest, runnercontract.ErrorCodeStateInvalid, "Bad Request", "a kept state needs the SHA-256 of its bytes")
		return
	}
	// The reason is a label for the person who recovers the state. Only codes the contract defines
	// are stored, and a state is kept whatever label it arrives with.
	sent := c.GetHeader(runnercontract.KeptStateReasonHeader)
	reason := runnercontract.KeptStateReason(sent)
	if reason != sent {
		logger.Warnf("Kept state of run %s arrived with a reason the contract does not define (%d bytes); stored as %s", runID, len(sent), reason)
	}
	final := c.GetHeader(runnercontract.StateFinalHeader) == "true"
	// The snapshot's number orders the kept states of the attempt. A keep without one, or with one
	// that is no number, is still kept: it ranks below the numbered ones.
	var sequence *int64
	if n, err := strconv.ParseInt(c.GetHeader(runnercontract.StateSequenceHeader), 10, 64); err == nil && n >= 0 {
		sequence = &n
	}
	// Held to the apply attempt the token names, like a state upload. A request is late when its token
	// expired or its run is no longer that attempt's live claim; a late request creates no record.
	late := c.GetBool(middleware.ExpiredJobTokenKey) || !liveApplyClaim(c, &run, principal.Attempt)
	if !late && !h.authorizeRunnerForRunReport(c, &run) {
		return
	}
	attempt, ok := h.applyAttemptFor(c, &run, principal.Attempt, late)
	if !ok || !authorizeStateDelivery(c, attempt, &run) {
		return
	}
	now := time.Now()
	states := repository.NewKeptStateRepository(h.db)
	// The same bytes of the same attempt were kept before: nothing is read or written again, also
	// after the attempt closed. Sent again as final, they close the attempt as a final keep does.
	if earlier, found, ok := h.repeatedKeep(c, states, run.ID, attempt.Attempt, digest, final); !ok {
		return
	} else if found {
		jsonapi.WriteMeta(c, http.StatusOK, KeptStateResponse{ID: earlier.ID.String()})
		return
	}
	// Refused before a row exists, so a token past its time leaves nothing behind however often it
	// is sent.
	attempts := repository.NewApplyAttemptRepository(h.db)
	if stored, err := attempts.HoldsUpload(ctx, attempt, digest); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	} else if stored {
		jsonapi.WriteMeta(c, http.StatusOK, KeptStateResponse{Stored: true})
		return
	}
	if keeps, err := attempts.MayKeep(ctx, attempt, digest, now); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	} else if !keeps {
		writeRunnerForbidden(c, "this apply attempt no longer has its state kept")
		return
	}
	// Room is taken before the body is read and before a row exists, so a request that finds none
	// costs nothing and its executor sends it again.
	release, err := h.keptStateCapacity.Acquire(attempt.OrganizationID)
	if apierror.StatePublication(c, err) {
		return
	}
	defer release()
	begin := func() (*models.KeptState, bool, error) {
		return states.Begin(ctx, &models.KeptState{
			WorkspaceID: attempt.WorkspaceID, OrganizationID: attempt.OrganizationID, RunID: run.ID, Attempt: attempt.Attempt,
			Digest: digest, Reason: reason, Sequence: sequence, Final: final,
		}, time.Now())
	}
	row, repeat, err := begin()
	if errors.Is(err, repository.ErrKeptStateBacklog) {
		// The attempt's given-up states still hold their parts. The upload removes them itself, so
		// that the newest state of an apply does not wait for the disposal loop.
		h.clearKeptStateBacklog(ctx, states, run.ID, attempt.Attempt)
		row, repeat, err = begin()
	}
	switch {
	case errors.Is(err, repository.ErrKeptStateAttemptClosed):
		writeRunnerForbidden(c, "this apply attempt no longer has its state kept")
		return
	case errors.Is(err, repository.ErrKeptStateArriving), errors.Is(err, repository.ErrKeptStateBacklog):
		// Another upload of the attempt is arriving, or storage did not let its given-up states go.
		// Both pass, so the executor is told to send again, before its body is read.
		apierror.StatePublication(c, state.ErrPublicationCapacity)
		return
	case err != nil:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	case repeat:
		// Kept by another request between the lookup above and here. Begin found it under the
		// attempt's lock and, for a final repeat, marked it final and closed the attempt there.
		jsonapi.WriteMeta(c, http.StatusOK, KeptStateResponse{ID: row.ID.String()})
		return
	}
	// Only a row that is still arriving is given up: one that was kept stays, whatever this request
	// saw of it.
	giveUp := func() {
		if err := states.GiveUp(context.WithoutCancel(ctx), row.ID); err != nil {
			logger.Warnf("Kept state %s of run %s could not be given up: %v", row.ID, run.ID, err)
		}
	}

	// The upload has its own time, apart from the server's limits for an ordinary request: the
	// state can be large and its link slow, and this request is the last way to hand it over. A
	// writer that cannot move its deadlines keeps the server's.
	deadline := now.Add(keptStateUploadTime)
	control := http.NewResponseController(c.Writer)
	if err := control.SetWriteDeadline(deadline.Add(time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Warnf("Kept state of run %s keeps the server's write timeout: %v", run.ID, err)
	}
	// Each part gets its own time to arrive, never past the upload's: a body that stalls is cut off
	// and gives its room back.
	nextPart := func() {
		by := time.Now().Add(keptStatePartTime)
		if by.After(deadline) {
			by = deadline
		}
		if err := control.SetReadDeadline(by); err != nil && !errors.Is(err, http.ErrNotSupported) {
			logger.Warnf("Kept state of run %s keeps the server's read timeout: %v", run.ID, err)
		}
	}
	uploadCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	size, parts, err := h.storeKeptParts(uploadCtx, c.Request.Body, row, digest, nextPart)
	if err == nil {
		// An upload that ran out of its time is not kept, even if its last part was stored.
		err = uploadCtx.Err()
	}
	if err != nil {
		giveUp()
		switch {
		case errors.Is(err, errKeptStateDigest):
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the bytes do not match the digest they were sent with")
		case errors.Is(err, errKeptStateTooLarge):
			jsonapi.WriteCodedError(c, http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge, "Payload Too Large", "the state is larger than a kept state may be")
		default:
			logger.Warnf("Keeping the state of run %s failed: %v", run.ID, err)
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to keep the state")
		}
		return
	}
	// The attempt is judged again in the transaction that makes the state kept: it can have closed
	// while the bytes arrived.
	// The step runs inside the upload's time, also while it waits for the attempt's lock.
	kept, err := states.MarkKept(uploadCtx, row.ID, size, parts, final, func(tx *gorm.DB, kept *models.KeptState, replaced []models.KeptState) error {
		return h.recordReplacedStates(c, tx, principal.RunnerID, kept, replaced)
	})
	if err != nil && !errors.Is(err, repository.ErrKeptStateAttemptClosed) {
		// The step can have committed with only its answer lost. What the database holds decides: a
		// state that is kept is answered as kept, and it is never given up from here. The attempt's
		// kept state with these bytes is this row, or an earlier one the step gave this row up for.
		if stored, lookErr := states.Repeat(context.WithoutCancel(ctx), run.ID, attempt.Attempt, digest); lookErr == nil {
			kept, err = stored, nil
		}
	}
	switch {
	case errors.Is(err, repository.ErrKeptStateAttemptClosed):
		writeRunnerForbidden(c, "this apply attempt no longer has its state kept")
		return
	case err != nil:
		giveUp()
		logger.Warnf("Marking the state of run %s kept failed: %v", run.ID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Failed to keep the state")
		return
	}
	logger.Infof("Kept a state of run %s, attempt %d (%d bytes, reason %s, final %t)", run.ID, attempt.Attempt, size, reason, final)
	jsonapi.WriteMeta(c, http.StatusOK, KeptStateResponse{ID: kept.ID.String()})
}

// recordReplacedStates writes, in tx, an audit event for each earlier state of the attempt that was
// given up for kept. A failed write is reported and returned; the state is kept without it.
func (h *RunnerAgentHandler) recordReplacedStates(c *gin.Context, tx *gorm.DB, runnerID uuid.UUID, kept *models.KeptState, replaced []models.KeptState) error {
	ctx := tx.Statement.Context
	name := runnerID.String()
	var launcher models.Runner
	if err := tx.Select("name").Take(&launcher, "id = ?", runnerID).Error; err == nil {
		name = launcher.Name
	}
	scope := audit.Scope{OrganizationID: &kept.OrganizationID, WorkspaceID: &kept.WorkspaceID}
	var workspace models.Workspace
	if err := tx.Unscoped().Select("project_id").Take(&workspace, "id = ?", kept.WorkspaceID).Error; err == nil {
		scope.ProjectID = &workspace.ProjectID
	}
	// The launcher's executor sends the state with its job token, so that is the token on the event.
	sent, meta := audit.RequestMeta(c), launcherMeta(c, name)
	meta.AuthMethod, meta.TokenKind = sent.AuthMethod, sent.TokenKind
	reason := "newer_state_of_attempt"
	events := make([]coreaudit.Event, 0, len(replaced))
	for i := range replaced {
		row := &replaced[i]
		ev := audit.ResourceEvent("replace", models.KeptStateAuditResource, row.ID.String(), "", map[string]any{
			"run_id": row.RunID, "attempt": row.Attempt, "sequence": row.Sequence, "reason": row.Reason, "size": row.SizeBytes, "replaced_by": kept.ID.String(),
		}, scope, meta)
		ev.Reason = &reason
		events = append(events, ev)
	}
	if err := h.auditRecorder().WithTx(tx).RecordAll(ctx, events); err != nil {
		audit.ReportWriteFailure(ctx, "replace kept state", err)
		return err
	}
	return nil
}

// keptStateBacklogTime is how long an upload spends on removing the given-up states of its attempt
// before it is told to come back.
const keptStateBacklogTime = 10 * time.Second

// clearKeptStateBacklog removes the parts of the attempt's given-up states that still wait for
// disposal, as the disposal loop would. A failure leaves them to the loop, and the caller's next
// Begin answers the backlog again.
func (h *RunnerAgentHandler) clearKeptStateBacklog(ctx context.Context, states *repository.KeptStateRepository, runID string, attempt int) {
	if h.storageClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, keptStateBacklogTime)
	defer cancel()
	waiting, err := states.WaitingOfAttempt(ctx, runID, attempt)
	if err != nil {
		logger.Warnf("Kept states of run %s that wait for disposal could not be listed: %v", runID, err)
		return
	}
	for _, row := range waiting {
		if err := state.DisposeKeptState(ctx, h.storageClient, states, &row, time.Now()); err != nil {
			logger.Warnf("Disposal of kept state %s of run %s is pending: %v", row.ID, runID, err)
		}
	}
}

var (
	errKeptStateDigest   = errors.New("the kept state's bytes do not match its digest")
	errKeptStateTooLarge = errors.New("the kept state is too large")
)

// storeKeptParts reads body a part at a time, seals each part and stores it under the kept state's
// prefix. It returns the size and the number of parts once all bytes arrived and their digest is the
// one announced. It never holds more than one part, and calls nextPart before it reads each.
func (h *RunnerAgentHandler) storeKeptParts(ctx context.Context, body io.Reader, row *models.KeptState, digest []byte, nextPart func()) (size int64, parts int, err error) {
	if h.storageClient == nil {
		return 0, 0, errors.New("state storage unavailable")
	}
	sum := sha256.New()
	buf := make([]byte, models.KeptStatePartBytes)
	for {
		nextPart()
		n, readErr := io.ReadFull(body, buf)
		if n > 0 {
			size += int64(n)
			if size > MaxKeptStateBytes {
				return 0, 0, errKeptStateTooLarge
			}
			sum.Write(buf[:n])
			sealed, err := h.cryptoService.EncryptAtRest(buf[:n])
			if err != nil {
				return 0, 0, err
			}
			// The unsealed part is reused for the next read, so it is copied when it was not sealed.
			if h.cryptoService == nil {
				sealed = bytes.Clone(sealed)
			}
			if err := h.storageClient.Put(ctx, models.KeptStatePartKey(row.WorkspaceID, row.ID, parts), sealed); err != nil {
				return 0, 0, err
			}
			parts++
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		if readErr != nil {
			return 0, 0, readErr
		}
	}
	if size == 0 || !bytes.Equal(sum.Sum(nil), digest) {
		return 0, 0, errKeptStateDigest
	}
	return size, parts, nil
}

// repeatedKeep looks for the state the attempt already kept with this digest. Sent as final, the
// repeat marks that state final and closes the attempt, under the attempt's lock. ok is false when it
// wrote an error answer.
func (h *RunnerAgentHandler) repeatedKeep(c *gin.Context, states *repository.KeptStateRepository, runID string, attempt int, digest []byte, final bool) (kept *models.KeptState, found, ok bool) {
	ctx := c.Request.Context()
	var err error
	if final {
		kept, err = states.FinalRepeat(ctx, runID, attempt, digest)
	} else {
		kept, err = states.Repeat(ctx, runID, attempt, digest)
	}
	switch {
	case err == nil:
		return kept, true, true
	case errors.Is(err, gorm.ErrRecordNotFound):
		return nil, false, true
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false, false
	}
}
