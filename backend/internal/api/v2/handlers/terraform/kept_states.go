// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// KeptStateHandler lists, reads, downloads and deletes the states a workspace's applies left that
// did not become its current state. Nothing here makes a kept state current.
type KeptStateHandler struct {
	keptStates    *repository.KeptStateRepository
	workspaceRepo *repository.WorkspaceRepository
	authService   *auth.Service
	rbacService   *rbac.Service
	storageClient storage.Client
	crypto        *crypto.CryptoService
	orgResolver   middleware.OrgResolver
	recorder      coreaudit.Recorder
	// downloads bounds the downloads of this process, apart from the uploads and from the other
	// state operations: each holds two parts of a kept state in memory.
	downloads *state.KeptStateCapacity
}

// NewKeptStateHandler builds the handler. cryptoService unseals the parts and is nil for an
// installation without an encryption key, whose parts are stored as they arrived.
func NewKeptStateHandler(db *gorm.DB, workspaceRepo *repository.WorkspaceRepository, authService *auth.Service, rbacService *rbac.Service,
	storageClient storage.Client, cryptoService *crypto.CryptoService, orgResolver middleware.OrgResolver,
) *KeptStateHandler {
	h := &KeptStateHandler{
		keptStates: repository.NewKeptStateRepository(db), workspaceRepo: workspaceRepo, authService: authService, rbacService: rbacService,
		storageClient: storageClient, crypto: cryptoService, orgResolver: orgResolver,
		downloads: &state.KeptStateCapacity{PerOrganization: 2},
	}
	if db != nil {
		h.recorder = audit.New(db)
	}
	return h
}

// KeptStateAttributes describes a kept state. Its bytes are only ever downloaded.
type KeptStateAttributes struct {
	// Reason is the code the state upload was refused with.
	Reason      string `json:"reason"`
	Size        int64  `json:"size"`
	RunID       string `json:"run-id"`
	Attempt     int    `json:"attempt"`
	WorkspaceID string `json:"workspace-id"`
	// Sequence is the number the apply's executor gave this state, which orders the kept states of
	// one attempt, and null when it sent none. Final marks the state it sent after its engine exited.
	Sequence *int64 `json:"sequence"`
	Final    bool   `json:"final"`
	KeptAt   string `json:"kept-at"`
}

// KeptStateLinks points at the download of a kept state.
type KeptStateLinks struct {
	Download string `json:"download"`
}

func keptStateResource(row *models.KeptState) jsonapi.Resource[KeptStateAttributes] {
	keptAt := row.CreatedAt
	if row.KeptAt != nil {
		keptAt = *row.KeptAt
	}
	id := row.ID.String()
	return jsonapi.Resource[KeptStateAttributes]{
		ID: id, Type: "kept-states",
		Attributes: KeptStateAttributes{Reason: row.Reason, Size: row.SizeBytes, RunID: row.RunID, Attempt: row.Attempt, WorkspaceID: row.WorkspaceID, Sequence: row.Sequence, Final: row.Final, KeptAt: jsonapi.FormatTime(keptAt)},
		Links:      KeptStateLinks{Download: "/api/v2/kept-states/" + id + "/download"},
	}
}

// writeKeptStateNotFound is the one answer of the routes that name a kept state to every caller
// they do not serve, whatever the cause, so the answer never says that a kept state exists.
func writeKeptStateNotFound(c *gin.Context) {
	jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Kept state not found")
}

// keptStateFor returns the kept state the request names, with its workspace and the caller, when the
// caller holds permission on that workspace. It resolves the workspace, holds a token to its
// organization and to what its scope allows, and then checks the permission as the token's scope
// judges it, never as the person who created the token. Every failure is the same 404, written here.
func (h *KeptStateHandler) keptStateFor(c *gin.Context, permission rbac.Permission) (*models.KeptState, *models.Workspace, *models.User, bool) {
	c.Header("Cache-Control", "private, no-store")
	ctx := c.Request.Context()
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, nil, nil, false
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	row, err := h.keptStates.GetKept(ctx, id)
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			logger.Warnf("Reading kept state %s: %v", id, err)
		}
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	workspace, err := h.workspaceRepo.GetByID(row.WorkspaceID)
	if err != nil {
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	if _, denial := middleware.TokenOrgDenial(c, h.orgResolver, row.OrganizationID); denial != "" {
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	if permission == rbac.PermissionFullStateWrite && !middleware.TokenMayWriteOrg(c, row.OrganizationID) {
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	if allowed, err := h.rbacService.CheckWorkspacePermission(ctx, user.ID, workspace.ID, permission, workspace.ProjectID); err != nil || !allowed {
		writeKeptStateNotFound(c)
		return nil, nil, nil, false
	}
	return row, workspace, user, true
}

// List returns the kept states of a workspace, newest first.
// GET /api/v2/workspaces/:id/kept-states
func (h *KeptStateHandler) List(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	workspace, err := h.workspaceRepo.GetByID(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	// Decided before anything about kept states is read, so the refusal is the same with and without.
	if !canReadFullState(c, h.rbacService, user.ID, workspace) {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to read the state of this workspace", "Workspace not found")
		return
	}
	rows, err := h.keptStates.ListKept(c.Request.Context(), workspace.ID)
	if err != nil {
		apierror.Internal(c, "Failed to list the kept states", err)
		return
	}
	data := make([]jsonapi.Resource[KeptStateAttributes], 0, len(rows))
	for i := range rows {
		data = append(data, keptStateResource(&rows[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Get returns one kept state.
// GET /api/v2/kept-states/:id
func (h *KeptStateHandler) Get(c *gin.Context) {
	row, _, _, ok := h.keptStateFor(c, rbac.PermissionFullStateRead)
	if !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, keptStateResource(row))
}

// Delete removes a kept state. Its row stops being listed at once, and the disposal loop removes
// its parts.
// DELETE /api/v2/kept-states/:id
func (h *KeptStateHandler) Delete(c *gin.Context) {
	row, workspace, _, ok := h.keptStateFor(c, rbac.PermissionFullStateWrite)
	if !ok {
		return
	}
	err := h.keptStates.DeleteKept(c.Request.Context(), row.ID, workspace.ID, workspace.ProjectID, func(tx *gorm.DB) error {
		if h.recorder == nil {
			return nil
		}
		return h.record(c, h.recorder.WithTx(tx), "delete", row, workspace)
	})
	switch {
	case err == nil:
	case errors.Is(err, repository.ErrKeptStateTransition), errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, repository.ErrWorkspaceProjectChanged):
		// Deleted by another request since it was read, or its workspace is in a project the caller
		// was not checked in: it does not exist for this request.
		writeKeptStateNotFound(c)
		return
	default:
		apierror.Internal(c, "Failed to delete the kept state", err)
		return
	}
	c.Status(http.StatusNoContent)
}

// Download streams the bytes of a kept state, part by part. The last part is sent only once the
// digest of all of them is the one the state was kept with, so a download whose parts were changed,
// lost or reordered ends short of its announced length and the client sees a broken transfer, never a
// complete file.
// GET /api/v2/kept-states/:id/download
func (h *KeptStateHandler) Download(c *gin.Context) {
	row, workspace, _, ok := h.keptStateFor(c, rbac.PermissionFullStateRead)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	if h.storageClient == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "State storage unavailable")
		return
	}
	release, err := h.downloads.Acquire(row.OrganizationID)
	if apierror.StatePublication(c, err) {
		return
	}
	defer release()
	// A download has the time an upload has, apart from the server's limit for an ordinary answer:
	// a large state on a slow link is still the state a person needs back.
	deadline := time.Now().Add(keptStateDownloadTime)
	if err := http.NewResponseController(c.Writer).SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		logger.Warnf("Download of kept state %s keeps the server's write timeout: %v", row.ID, err)
	}
	// The same time bounds the reads from storage, so one that never answers does not hold the
	// download's room.
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// The audit event is written before the first byte, so it also names a download that broke off, and
	// no state leaves without one.
	if err := h.record(c, h.recorder, "download", row, workspace); err != nil {
		apierror.Internal(c, "Failed to record the download of the kept state", err)
		return
	}

	sum := sha256.New()
	var size int64
	var held []byte // the part read last, not yet sent
	started := false
	send := func(part []byte) bool {
		if !started {
			c.Header("Content-Type", "application/octet-stream")
			c.Header("Content-Disposition", `attachment; filename="kept-state-`+row.ID.String()+`.tfstate"`)
			c.Header("X-Content-Type-Options", "nosniff")
			c.Header("Content-Length", strconv.FormatInt(row.SizeBytes, 10))
			c.Status(http.StatusOK)
			started = true
		}
		_, err := c.Writer.Write(part)
		return err == nil
	}
	fail := func(err error) {
		logger.Warnf("Download of kept state %s of workspace %s stopped: %v", row.ID, row.WorkspaceID, err)
		if !started && !apierror.StateUnreadable(c, err) {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to load the kept state")
		}
		// Otherwise the answer ends short of its Content-Length, which closes the connection.
	}
	for part := range row.Parts {
		plain, err := h.readPart(ctx, row, part)
		if err != nil {
			fail(err)
			return
		}
		sum.Write(plain)
		size += int64(len(plain))
		if size > row.SizeBytes {
			fail(errors.New("the parts are larger than the kept state"))
			return
		}
		if held != nil && !send(held) {
			return
		}
		held = plain
	}
	if size != row.SizeBytes || !bytes.Equal(sum.Sum(nil), row.Digest) {
		fail(errors.New("the parts do not match the digest the state was kept with"))
		return
	}
	send(held)
}

// keptStateDownloadTime is how long a download of a kept state may take. A variable so that a test
// can shorten it.
var keptStateDownloadTime = models.KeptStateUploadTime

// readPart reads one part of a kept state and unseals it.
func (h *KeptStateHandler) readPart(ctx context.Context, row *models.KeptState, part int) ([]byte, error) {
	sealed, err := h.storageClient.Get(ctx, models.KeptStatePartKey(row.WorkspaceID, row.ID, part))
	if err != nil {
		return nil, fmt.Errorf("reading part %d: %w", part, err)
	}
	plain, err := h.crypto.DecryptAtRest(sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("unsealing state part %d: %w: %w", part, state.ErrUnreadableState, err)
	}
	if len(plain) == 0 {
		return nil, fmt.Errorf("part %d is empty", part)
	}
	return plain, nil
}

// record writes the audit event of a download or a deletion through recorder, naming the caller. A
// failed write is reported and returned, and the caller then refuses the request.
func (h *KeptStateHandler) record(c *gin.Context, recorder coreaudit.Recorder, action string, row *models.KeptState, workspace *models.Workspace) error {
	if recorder == nil {
		return nil
	}
	details := map[string]any{"run_id": row.RunID, "attempt": row.Attempt, "reason": row.Reason, "size": row.SizeBytes}
	ev := audit.ResourceEvent(action, models.KeptStateAuditResource, row.ID.String(), "", details,
		audit.Scope{OrganizationID: &row.OrganizationID, ProjectID: &workspace.ProjectID, WorkspaceID: &row.WorkspaceID}, audit.RequestMeta(c))
	if err := recorder.Record(c.Request.Context(), ev); err != nil {
		audit.ReportWriteFailure(c.Request.Context(), action+" kept state", err)
		return err
	}
	return nil
}
