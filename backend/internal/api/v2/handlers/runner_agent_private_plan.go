// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/runtask"
)

func (h *RunnerAgentHandler) capturePrivatePlan(ctx context.Context, run *models.Run, output string) error {
	if output == "" {
		return nil
	}
	crypto := h.atRest()
	if h.storageClient == nil || crypto == nil {
		if runtask.ProtectedPlanDeliveryEnabled() {
			return errors.New("encrypted private plan storage is unavailable")
		}
		return nil
	}
	if len(output) > models.MaxPrivatePlanJSONBytes || !strings.HasPrefix(strings.TrimSpace(output), "{") || !json.Valid([]byte(output)) {
		return errors.New("the reported plan JSON is invalid or exceeds its artifact limit")
	}
	digest := sha256.Sum256([]byte(output))
	encoded := hex.EncodeToString(digest[:])
	if run.PlanJSONDigest != "" && run.PlanJSONDigest != encoded {
		return errors.New("the original plan already has a different private artifact")
	}
	sealed, err := crypto.EncryptAtRest([]byte(output))
	if err != nil {
		return err
	}
	// The recorded digest names exact bytes. An acknowledged retry of this
	// publication writes the same object and cannot overwrite a different plan.
	key := models.RunPrivatePlanJSONKey(run.ID, encoded)
	if err := h.storageClient.PutStream(ctx, key, bytes.NewReader(sealed), int64(len(sealed))); err != nil {
		return err
	}
	run.PlanJSONDigest = encoded
	return nil
}
