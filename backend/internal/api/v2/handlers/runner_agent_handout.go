// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/tofu"
	"github.com/zclconf/go-cty/cty"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// errHandoutRefused marks a refusal the final authorization has already answered.
var errHandoutRefused = errors.New("credential handout refused")

// finalizeHandout runs the final authorization of a credential handout (#1262, D1). In one
// transaction it locks the organization row FOR SHARE, then lets lockJob lock the job row and check
// that the requesting attempt still holds it, then, for a request made with a job token, locks that
// token's key row FOR SHARE and checks it still authorizes the attempt, and last runs issue for any
// write the handout makes, such as a registry key. Organization deletion locks the same organization
// row FOR UPDATE first, so it is ordered before or after this transaction as a whole: the commit is
// the cut-off. Every refusal is answered on c; the caller sends its prepared response only when this
// returns true, after the commit.
func (h *RunnerAgentHandler) finalizeHandout(c *gin.Context, orgID uuid.UUID, lockJob func(tx *gorm.DB) bool, issue func(tx *gorm.DB) error) bool {
	principal, viaJobToken := callingJob(c)
	var presented *models.APIKey
	if viaJobToken {
		raw, _ := c.Get("api_key")
		presented, _ = raw.(*models.APIKey)
		if presented == nil {
			writeRunnerForbidden(c, "job token is unavailable")
			return false
		}
	}
	err := h.db.WithContext(c.Request.Context()).Transaction(func(tx *gorm.DB) error {
		if !lockLiveOrganization(c, tx, orgID) {
			return errHandoutRefused
		}
		if !lockJob(tx) {
			return errHandoutRefused
		}
		if viaJobToken && !jobKeyStillAuthorizes(c, tx, presented, principal) {
			return errHandoutRefused
		}
		if issue != nil {
			return issue(tx)
		}
		return nil
	})
	if err != nil {
		if !c.Writer.Written() {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

func recordPhase(run *models.Run) string {
	if run.Status == models.RunStatusApplying {
		return "apply"
	}
	return "plan"
}

// runInputSecretEntries uses the metadata of the inputs in the answer, without reading them again.
func runInputSecretEntries(variables, environment map[string]variable.RunVariable) []repository.JobSecretEntry {
	var entries []repository.JobSecretEntry
	add := func(entry repository.JobSecretEntry, hcl bool) {
		entries = append(entries, entry)
		if hcl {
			for _, literal := range tofu.ExpressionLiterals(entry.Value) {
				entry.Value = literal
				entries = append(entries, entry)
			}
		}
	}
	for name, input := range variables {
		if !input.IsSensitive() && !input.RunOverride {
			continue
		}
		class := repository.JobSecret
		if !input.IsSensitive() && !environment["TF_VAR_"+name].IsSensitive() {
			class = repository.JobSecretUnmarked
		}
		value := input.Value
		if !input.HCL {
			value = cty.StringVal(value).AsString()
		}
		add(repository.JobSecretEntry{Name: name, Value: value, Class: class}, input.HCL)
	}
	for name, input := range environment {
		if !input.IsSensitive() {
			continue
		}
		entry := repository.JobSecretEntry{Name: name, Value: input.Value, Class: repository.JobSecret}
		isTofuInput := strings.HasPrefix(name, "TF_VAR_")
		add(entry, isTofuInput)
		if isTofuInput {
			if normalized := cty.StringVal(entry.Value).AsString(); normalized != entry.Value {
				entry.Value = normalized
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

// sensitiveValues are the values of entries that the run's output hides. An override that a run set itself
// and nothing marks as sensitive is not one of them.
func sensitiveValues(entries []repository.JobSecretEntry) []string {
	var values []string
	for _, entry := range entries {
		if entry.Class == repository.JobSecret && entry.Value != "" {
			values = append(values, entry.Value)
		}
	}
	slices.Sort(values)
	return slices.Compact(values)
}

// planSecretEntries are the secret inputs a run's plan was given. Its apply works with those values, also
// when the workspace has replaced or deleted them since, so the apply's output hides them too. There are
// none when the plan's record is missing or erased.
func (h *RunnerAgentHandler) planSecretEntries(ctx context.Context, orgID uuid.UUID, runID string) ([]repository.JobSecretEntry, error) {
	entries, _, err := repository.ReadRunSecretRecord(ctx, h.db, h.cryptoService, orgID, runID, "plan")
	return entries, err
}

// jobKeyStillAuthorizes locks the presented job token's key row FOR SHARE and checks that it still
// exists, is unexpired, belongs to the organization it was issued in and names the same attempt
// (#1262, D1), as revalidateBlobClaim does for a required-content read. A token that expired or was
// revoked while the response was prepared gets the coded token-revoked refusal.
func jobKeyStillAuthorizes(c *gin.Context, tx *gorm.DB, presented *models.APIKey, principal apikey.JobPrincipal) bool {
	var key models.APIKey
	if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).First(&key, "id = ?", presented.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "the job token was revoked")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	actual, valid := apikey.ParseJobPrincipal(key.Scopes)
	if key.Kind != models.APIKeyKindJob || !valid || actual != principal ||
		key.ExpiresAt != nil && !key.ExpiresAt.After(time.Now()) ||
		key.OrganizationID == nil || presented.OrganizationID == nil || *key.OrganizationID != *presented.OrganizationID {
		jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, "Forbidden", "the job token no longer authorizes this claim")
		return false
	}
	return true
}

// writeHandoutTerminal answers a settled refusal with the coded terminal 403 that the executor's
// client and the launcher both treat as the end of the job, so no failed-start report follows
// (#1262, D4).
func writeHandoutTerminal(c *gin.Context, detail string) {
	jsonapi.WriteCodedError(c, http.StatusForbidden, runnercontract.ErrorCodeJobTerminal, "Forbidden", detail)
}

// heldResponse buffers what a handler writes while it prepares a credential-bearing response, so
// nothing reaches the client before the final authorization commits (#1262, D3). Headers go to the
// real writer's header map; the status and body wait in the buffer.
type heldResponse struct {
	gin.ResponseWriter
	real   gin.ResponseWriter
	c      *gin.Context
	status int
	body   bytes.Buffer
}

// holdResponse swaps c's writer for a buffer until release or discard.
func holdResponse(c *gin.Context) *heldResponse {
	held := &heldResponse{ResponseWriter: c.Writer, real: c.Writer, c: c}
	c.Writer = held
	return held
}

func (w *heldResponse) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *heldResponse) WriteHeaderNow() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
}

func (w *heldResponse) Write(data []byte) (int, error) {
	w.WriteHeaderNow()
	return w.body.Write(data)
}

func (w *heldResponse) WriteString(s string) (int, error) {
	w.WriteHeaderNow()
	return w.body.WriteString(s)
}

func (w *heldResponse) Status() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *heldResponse) Size() int {
	if w.status == 0 {
		return -1
	}
	return w.body.Len()
}

func (w *heldResponse) Written() bool { return w.status != 0 }

// discard drops what was held and restores the real writer, for a refusal to answer instead.
func (w *heldResponse) discard() { w.c.Writer = w.real }

// release restores the real writer and sends what was held.
func (w *heldResponse) release() {
	w.c.Writer = w.real
	if w.status == 0 {
		return
	}
	w.real.WriteHeader(w.status)
	_, _ = w.real.Write(w.body.Bytes())
}

// captureVersion reads the run's source only within its workspace.
func captureVersion(db *gorm.DB, run *models.Run) (*models.ConfigurationVersion, error) {
	if run.ConfigurationVersionID == nil {
		return nil, repository.ErrCaptureLinkChanged
	}
	var cv models.ConfigurationVersion
	if err := db.Take(&cv, "id = ? AND workspace_id = ?", *run.ConfigurationVersionID, run.WorkspaceID).Error; err != nil {
		return nil, fmt.Errorf("reading the configuration version of run %s: %w", run.ID, err)
	}
	return &cv, nil
}

func captureLinkMatches(cv *models.ConfigurationVersion, ws *models.Workspace) bool {
	return cv.VCSLinkGeneration != nil && *cv.VCSLinkGeneration == ws.VCSLinkGeneration &&
		cv.VCSConnectionID != nil && ws.VCSConnectionID != nil && *cv.VCSConnectionID == *ws.VCSConnectionID &&
		cv.VCSRepository != "" && cv.VCSRepository == ws.VCSRepository
}

// authorizeCaptureSource holds the workspace row until the handout commits. A disconnect or
// relink that commits first is visible here. A later one cannot invalidate a credential already served.
func authorizeCaptureSource(tx *gorm.DB, item *models.WorkItem, prepared *models.ConfigurationVersion) error {
	var run models.Run
	if err := tx.Select("id", "workspace_id", "configuration_version_id").Take(&run, "id = ?", *item.RunID).Error; err != nil {
		return fmt.Errorf("reading the run of work item %s: %w", item.ID, err)
	}
	if err := repository.NewWorkspaceRepository(tx).LockMutation(run.WorkspaceID); err != nil {
		return err
	}
	var ws models.Workspace
	if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).Take(&ws, "id = ?", run.WorkspaceID).Error; err != nil {
		return fmt.Errorf("locking the workspace of run %s: %w", run.ID, err)
	}
	cv, err := captureVersion(tx, &run)
	if err != nil {
		return err
	}
	if !captureLinkMatches(cv, &ws) || !workItemRepositoryMatches(item, ws.VCSRepositoryID) || (prepared != nil && prepared.ID != cv.ID) {
		return repository.ErrCaptureLinkChanged
	}
	conn, err := repository.NewOrganizationScope(tx).VCSConnectionForProject(*cv.VCSConnectionID, ws.ProjectID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// The link is the recorded one, so the connection is either gone or limited to other projects.
		var limited int64
		if err := tx.Model(&models.VCSConnection{}).Where("id = ? AND organization_id = ?", *cv.VCSConnectionID, item.OrganizationID).
			Count(&limited).Error; err != nil {
			return fmt.Errorf("looking for the VCS connection of run %s: %w", run.ID, err)
		}
		if limited > 0 {
			return repository.ErrVCSConnectionUnavailable
		}
		return repository.ErrCaptureLinkChanged
	}
	if err == nil && conn.OrganizationID != item.OrganizationID {
		return repository.ErrCaptureLinkChanged
	}
	if err != nil {
		return fmt.Errorf("checking the VCS connection of run %s: %w", run.ID, err)
	}
	return nil
}
