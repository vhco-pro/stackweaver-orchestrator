// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// stateUploadIdentity reads the sequence number and the digest an executor sends with a state. An
// upload that names no sequence has sequence 0, which the rule counts as newer than every earlier
// upload of its attempt. The digest is always the one of the bytes that arrived; a header that names
// another means the body was cut off, which is answered without a code so the executor sends again.
func stateUploadIdentity(c *gin.Context, state []byte) (sequence int64, digest []byte, ok bool) {
	sum := sha256.Sum256(state)
	if sent := c.GetHeader(runnercontract.StateDigestHeader); sent != "" && sent != hex.EncodeToString(sum[:]) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the state does not match the digest it was sent with")
		return 0, nil, false
	}
	if header := c.GetHeader(runnercontract.StateSequenceHeader); header != "" {
		parsed, err := strconv.ParseInt(header, 10, 64)
		if err != nil || parsed < 1 {
			jsonapi.WriteCodedError(c, http.StatusBadRequest, runnercontract.ErrorCodeStateInvalid, "Bad Request", "the state's sequence number is not a positive integer")
			return 0, nil, false
		}
		sequence = parsed
	}
	return sequence, sum[:], true
}

// refuseStateUpload answers an upload the rule does not accept. For a repeat it writes nothing and
// returns the version that answers it.
func refuseStateUpload(c *gin.Context, attempt *models.ApplyAttempt, decision repository.StateUploadDecision) (repeatedVersion string) {
	switch decision {
	case repository.StateUploadRepeat:
		return *attempt.LastVersionID
	case repository.StateUploadSuperseded:
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeStateSuperseded, "Conflict",
			"The workspace's state is no longer the one this apply started from, or a later upload or attempt of the run exists.")
	case repository.StateUploadHeld:
		jsonapi.WriteCodedError(c, http.StatusConflict, runnercontract.ErrorCodeStateHeld, "Conflict",
			"Somebody else holds the workspace: a lock or another run. Or the workspace was deleted.")
	case repository.StateUploadClosed, repository.StateUploadAccept:
		// An accepted upload is never passed here; it is refused like a closed attempt if it is.
		writeRunnerForbidden(c, "this apply attempt no longer takes a state")
	}
	return ""
}
