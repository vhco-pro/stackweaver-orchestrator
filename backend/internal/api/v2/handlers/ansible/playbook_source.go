// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/capturemanifest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/snapshotbudget"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// The source-status states (docs/internal/plans/features/ansible/playbook-detail-redesign.md, P2).
const (
	sourceCurrent       = "current"
	sourceAhead         = "ahead"
	sourceRewound       = "rewound"
	sourceDiverged      = "diverged"
	sourceUnknown       = "unknown"
	sourceNotApplicable = "not-applicable"
)

// sourceCheckTimeout bounds the provider calls of one source-status read.
const sourceCheckTimeout = 5 * time.Second

// maxSnapshotFileBytes is the largest playbook file the snapshot-file route returns.
const maxSnapshotFileBytes = 1 << 20

// maxSnapshotArchiveBytes bounds the published archive read, as the executor's read is bounded.
const maxSnapshotArchiveBytes = 32 << 20

// SourceStatus is how the playbook's branch head compares with its published snapshot. It has no
// identity of its own, so it is written as JSON:API meta.
type SourceStatus struct {
	Branch         string `json:"branch"`
	SnapshotCommit string `json:"snapshot-commit"`
	HeadCommit     string `json:"head-commit"`
	AheadBy        int    `json:"ahead-by"`
	BehindBy       int    `json:"behind-by"`
	State          string `json:"state"`
	Reason         string `json:"reason,omitempty"`
	CheckedAt      string `json:"checked-at"`
	// The submodules and Git LFS pointers of the published snapshot (#1628, D7).
	capturemanifest.Members
}

// SourceStatusMeta is the source-status response's meta member.
type SourceStatusMeta struct {
	SourceStatus SourceStatus `json:"source-status"`
}

// SnapshotFile is the playbook file as the published snapshot holds it.
type SnapshotFile struct {
	Path      string `json:"path"`
	Commit    string `json:"commit"`
	Content   string `json:"content"`
	SizeBytes int64  `json:"size-bytes"`
}

// SnapshotFileMeta is the snapshot-file response's meta member.
type SnapshotFileMeta struct {
	SnapshotFile SnapshotFile `json:"snapshot-file"`
}

// SetSnapshotStorage attaches the object storage the published playbook snapshots are read from.
func (h *PlaybookHandler) SetSnapshotStorage(client storage.Client) {
	h.snapshots = client
}

// readablePlaybook loads the :id playbook and answers the request unless the caller may read it,
// with the check GetPlaybook applies.
func (h *PlaybookHandler) readablePlaybook(c *gin.Context) (*models.AnsiblePlaybook, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return nil, false
	}
	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	allowed, err := h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), user.ID,
		rbac.ResourceTypeAnsiblePlaybook, playbook.ID.String(), rbac.PermissionAnsiblePlaybookRead, &playbook.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, false
	}
	if !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, playbook.ProjectID, "You do not have permission to view this playbook", "Playbook not found")
		return nil, false
	}
	return playbook, true
}

// GetPlaybookSourceStatus compares the playbook's branch head with its published snapshot.
// GET /api/v2/ansible/playbooks/:id/source-status
func (h *PlaybookHandler) GetPlaybookSourceStatus(c *gin.Context) {
	playbook, ok := h.readablePlaybook(c)
	if !ok {
		return
	}
	branch := playbook.VCSBranch
	if branch == "" {
		branch = "main"
	}
	status := SourceStatus{
		Branch: branch, SnapshotCommit: playbook.CachedCommit, State: sourceNotApplicable,
		CheckedAt: jsonapi.FormatTime(time.Now()),
	}
	// A snapshot of another source says nothing about the repository the playbook has now.
	snapshotCurrent := playbook.SnapshotCurrent()
	if snapshotCurrent {
		upload, err := h.playbookRepo.PublishedUpload(playbook)
		switch {
		case err == nil:
			status.Members = capturemanifest.Of(upload.CaptureManifest)
		case !errors.Is(err, gorm.ErrRecordNotFound):
			logger.Errorf("reading what the snapshot of playbook %s recorded: %v", playbook.ID, err)
		}
	}
	if playbook.VCSConnectionID != nil && playbook.VCSRepository != "" &&
		playbook.SourceMode != models.PlaybookSourceModeFresh && playbook.PublishedSnapshotID != nil {
		// The stored reference is resolved within the playbook's organization before any
		// provider call: an old row can name another organization's connection.
		if conn := h.storedVCSConnection(c.Request.Context(), playbook); conn == nil {
			status.State, status.Reason = sourceUnknown, "the playbook's VCS connection is not available in its organization"
		} else if snapshotCurrent {
			h.compareSource(c.Request.Context(), conn, playbook, &status)
		}
	}
	jsonapi.WriteMeta(c, http.StatusOK, SourceStatusMeta{SourceStatus: status})
}

// compareSource checks the repository and compares its branch within sourceCheckTimeout.
func (h *PlaybookHandler) compareSource(ctx context.Context, conn *models.VCSConnection, playbook *models.AnsiblePlaybook, status *SourceStatus) {
	unknown := func(reason string) { status.State, status.Reason = sourceUnknown, reason }
	provider, err := h.provider(conn)
	if err != nil {
		unknown(err.Error())
		return
	}
	comparer, ok := provider.(vcs.BranchComparer)
	if !ok {
		unknown("the VCS provider cannot compare branches")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sourceCheckTimeout)
	defer cancel()
	repository, err := vcs.CheckRepositoryIdentity(ctx, h.vcsConnectionRepo.DB(), provider, conn, &models.AnsiblePlaybook{}, playbook.ID, vcs.RepositoryBinding{
		ID: playbook.VCSRepositoryID, ConfiguredName: playbook.VCSRepository, CurrentName: playbook.VCSRepositoryCurrent,
	})
	if err != nil {
		unknown(err.Error())
		return
	}
	owner, repo, found := vcs.RepositoryParts(conn.Provider, repository)
	if !found {
		unknown("the repository is not in owner/name form")
		return
	}
	head, err := comparer.BranchHead(ctx, conn, owner, repo, status.Branch)
	if err != nil {
		unknown(err.Error())
		return
	}
	status.HeadCommit = head
	if head == status.SnapshotCommit {
		status.State = sourceCurrent
		return
	}
	ahead, behind, err := comparer.Compare(ctx, conn, owner, repo, status.SnapshotCommit, head)
	if err != nil {
		unknown(err.Error())
		return
	}
	status.AheadBy, status.BehindBy = ahead, behind
	switch {
	case ahead > 0 && behind > 0:
		status.State = sourceDiverged
	case ahead > 0:
		status.State = sourceAhead
	case behind > 0:
		status.State = sourceRewound
	default:
		status.State = sourceCurrent
	}
}

// provider returns the VCS provider of a connection: the registry's, or a test's.
func (h *PlaybookHandler) provider(conn *models.VCSConnection) (vcs.ProviderService, error) {
	if h.providers == nil {
		return nil, errors.New("no VCS provider is configured")
	}
	return h.providers.GetProvider(conn)
}

// errSnapshotFileTooLarge marks a playbook file over maxSnapshotFileBytes.
var errSnapshotFileTooLarge = errors.New("the playbook file is larger than 1 MiB")

// GetPlaybookSnapshotFile returns the playbook file from the published snapshot jobs run. It never
// calls the VCS provider, so it answers for a GitHub token connection and during a provider outage.
// GET /api/v2/ansible/playbooks/:id/snapshot-file
func (h *PlaybookHandler) GetPlaybookSnapshotFile(c *gin.Context) {
	playbook, ok := h.readablePlaybook(c)
	if !ok {
		return
	}
	// A snapshot holds the whole repository it was captured from. One of another source would open a
	// file of that repository to the playbook's current path.
	if !playbook.SnapshotCurrent() || h.snapshots == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The playbook has no published snapshot")
		return
	}
	upload, err := h.playbookRepo.PublishedUpload(playbook)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The playbook has no published snapshot")
		return
	}
	if !snapshotbudget.TryAcquire() {
		snapshotbudget.WriteBusy(c)
		return
	}
	content, err := h.publishedFile(c.Request.Context(), playbook, upload)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		logger.Warnf("Missing playbook snapshot for playbook %s, key %q", playbook.ID, ansible.PlaybookCaptureKey(playbook.ID, upload.ID))
		jsonapi.WriteCodedError(c, http.StatusConflict, "playbook-snapshot-missing", "Conflict", "The playbook snapshot is missing. Sync the playbook.")
		return
	case errors.Is(err, errSnapshotFileTooLarge):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		return
	case errors.Is(err, cachedesc.ErrSnapshotTooLarge):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "The snapshot is too large to show the playbook file")
		return
	case err != nil:
		logger.Errorf("reading the snapshot file of playbook %s: %v", playbook.ID, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the playbook file from its snapshot")
		return
	}
	jsonapi.WriteMeta(c, http.StatusOK, SnapshotFileMeta{SnapshotFile: SnapshotFile{
		Path: playbook.PlaybookPath, Commit: upload.Commit, Content: string(content), SizeBytes: int64(len(content)),
	}})
}

// publishedFile reads the playbook's file from its published upload. The caller has taken the snapshot
// budget's slot, which publishedFile releases once the archive is no longer needed.
func (h *PlaybookHandler) publishedFile(ctx context.Context, playbook *models.AnsiblePlaybook, upload *models.PlaybookSnapshotUpload) ([]byte, error) {
	defer snapshotbudget.Release()
	data, err := storage.GetBounded(ctx, h.snapshots, ansible.PlaybookCaptureKey(playbook.ID, upload.ID), maxSnapshotArchiveBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != upload.SizeBytes || hex.EncodeToString(sum[:]) != upload.SHA256 {
		return nil, errors.New("the stored archive differs from its accepted upload")
	}
	return archiveFile(data, playbook.PlaybookPath)
}

// archiveFile extracts one file from a snapshot's tar.gz, refusing a file over maxSnapshotFileBytes and
// a snapshot that holds more than cachedesc.MaxSnapshotBytes before it.
func archiveFile(data []byte, file string) ([]byte, error) {
	content, ok, err := cachedesc.ReadSnapshotFile(bytes.NewReader(data), file, maxSnapshotFileBytes)
	switch {
	case errors.Is(err, cachedesc.ErrFileTooLarge):
		return nil, errSnapshotFileTooLarge
	case err != nil:
		return nil, fmt.Errorf("reading the snapshot: %w", err)
	case !ok:
		return nil, fmt.Errorf("the snapshot holds no %s", file)
	}
	return content, nil
}
