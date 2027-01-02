// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	errAssignedSnapshotUnavailable = errors.New("assigned playbook snapshot unavailable")
	errSnapshotClaimChanged        = errors.New("the job claim changed while reading the playbook snapshot")
)

// snapshotAdmissionCheckpoint, when set by a handler test, runs between a handout's first check of the
// job's snapshot and its final admission: "artifacts" for the artifacts and "download" for the archive.
var snapshotAdmissionCheckpoint func(ctx context.Context, stage string)

// assignedPlaybookSnapshot is the snapshot the job is bound to, or errAssignedSnapshotUnavailable when
// the job may not have it (ansible.JobSnapshotUsable). It takes no lock: a handout checks again in its
// final admission.
func (h *RunnerAgentHandler) assignedPlaybookSnapshot(ctx context.Context, job *models.AnsibleJob, playbook *models.AnsiblePlaybook) (*models.PlaybookSnapshotUpload, error) {
	upload, err := boundSnapshot(h.db.WithContext(ctx), job)
	if err != nil {
		return nil, err
	}
	if !ansible.JobSnapshotUsable(job, playbook, upload) {
		return nil, errAssignedSnapshotUnavailable
	}
	return upload, nil
}

// boundSnapshot reads the row of the snapshot the job is bound to.
func boundSnapshot(db *gorm.DB, job *models.AnsibleJob) (*models.PlaybookSnapshotUpload, error) {
	if job.PlaybookSnapshotUploadID == nil {
		return nil, errAssignedSnapshotUnavailable
	}
	var upload models.PlaybookSnapshotUpload
	if err := db.First(&upload, "id = ?", *job.PlaybookSnapshotUploadID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errAssignedSnapshotUnavailable
	} else if err != nil {
		return nil, fmt.Errorf("reading the job's playbook snapshot: %w", err)
	}
	return &upload, nil
}

// lockSnapshotPlaybook takes a share lock on the playbook of a job that is bound to a snapshot and returns
// it, or nil when the job has none or it was deleted. It is taken before the job's row lock, the order a
// launch, the held-job release and a deletion of the playbook take the two in. The lock orders a handout
// against an edit of the source: an edit that committed first refuses the handout, and one that commits
// later has no effect on it.
func lockSnapshotPlaybook(tx *gorm.DB, job *models.AnsibleJob) (*models.AnsiblePlaybook, error) {
	if job.PlaybookID == nil || job.PlaybookSnapshotUploadID == nil {
		return nil, nil //nolint:nilnil // the caller refuses a bound job without a playbook
	}
	var playbook models.AnsiblePlaybook
	if err := tx.Clauses(clause.Locking{Strength: "SHARE"}).
		Select("id", "published_snapshot_id", "vcs_connection_id", "vcs_repository", "vcs_branch", "playbook_path").
		First(&playbook, "id = ?", *job.PlaybookID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil //nolint:nilnil // deleted
	} else if err != nil {
		return nil, fmt.Errorf("locking the job's playbook: %w", err)
	}
	return &playbook, nil
}

// refuseUnavailableSnapshot is the final check that the job, which the caller has locked after playbook,
// may have the snapshot it is bound to; a job that is bound to none passes. It answers the refusal and
// reports whether it did.
func refuseUnavailableSnapshot(c *gin.Context, tx *gorm.DB, job *models.AnsibleJob, playbook *models.AnsiblePlaybook) bool {
	if job.PlaybookSnapshotUploadID == nil {
		return false
	}
	upload, err := boundSnapshot(tx, job)
	if err == nil && (playbook == nil || !ansible.JobSnapshotUsable(job, playbook, upload)) {
		err = errAssignedSnapshotUnavailable
	}
	if err != nil {
		writeAssignedSnapshotError(c, err)
		return true
	}
	return false
}

func assignedSnapshotValidator(id uuid.UUID) string { return "\"" + id.String() + "\"" }

func (h *RunnerAgentHandler) readAssignedPlaybookSnapshot(ctx context.Context, job *models.AnsibleJob, upload *models.PlaybookSnapshotUpload) ([]byte, error) {
	key := ansible.PlaybookCaptureKey(upload.PlaybookID, upload.ID)
	data, readErr := storage.GetBounded(ctx, h.storageClient, key, maxPlaybookSnapshotBytes)
	if errors.Is(readErr, storage.ErrNotFound) {
		logger.Warnf("Missing playbook snapshot for playbook %s, job %s, key %q", upload.PlaybookID, job.ID, key)
	}
	if readErr == nil {
		sum := sha256.Sum256(data)
		if int64(len(data)) != upload.SizeBytes || hex.EncodeToString(sum[:]) != upload.SHA256 {
			readErr = errors.New("the stored archive differs from its accepted upload")
		}
	}
	if snapshotAdmissionCheckpoint != nil {
		snapshotAdmissionCheckpoint(ctx, "download")
	}
	// Admission is the last database step. A reader admitted before an edit of the playbook's source can
	// finish serving its materialized bytes. A later reader sends none.
	if err := h.admitPlaybookSnapshotRead(ctx, job, upload); err != nil {
		return nil, err
	}
	if errors.Is(readErr, storage.ErrNotFound) {
		if err := h.endSnapshotReuse(ctx, upload); err != nil {
			logger.Errorf("Recording the missing snapshot of playbook %s: %v", upload.PlaybookID, err)
		}
	}
	return data, readErr
}

// endSnapshotReuse shows the last sync of a fresh playbook as failed when storage has lost the snapshot it
// published, so that the next launch updates from Git instead of reusing it within the cache timeout. A cached
// playbook keeps its status: its jobs run the snapshot whatever that says, and its page names what is missing.
func (h *RunnerAgentHandler) endSnapshotReuse(ctx context.Context, upload *models.PlaybookSnapshotUpload) error {
	return h.db.WithContext(ctx).Model(&models.AnsiblePlaybook{}).
		Where("id = ? AND published_snapshot_id = ? AND source_mode = ? AND last_sync_status = ?",
			upload.PlaybookID, upload.ID, models.PlaybookSourceModeFresh, "successful").
		Updates(map[string]any{"last_sync_status": "failed", "last_sync_error": "The synced playbook is missing from storage."}).Error
}

func (h *RunnerAgentHandler) admitPlaybookSnapshotRead(ctx context.Context, job *models.AnsibleJob, upload *models.PlaybookSnapshotUpload) error {
	return h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		playbook, err := lockSnapshotPlaybook(tx, job)
		if err != nil {
			return err
		}
		var current models.AnsibleJob
		err = tx.Clauses(clause.Locking{Strength: "SHARE"}).
			Where("id = ? AND project_id = ? AND runner_id IS NOT DISTINCT FROM ? AND agent_pool_id IS NOT DISTINCT FROM ? AND attempt = ?",
				job.ID, job.ProjectID, job.RunnerID, job.AgentPoolID, job.Attempt).First(&current).Error
		if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && ansibleJobFinished(&current)) {
			return errSnapshotClaimChanged
		}
		if err != nil {
			return err
		}
		if playbook == nil || !ansible.JobSnapshotUsable(&current, playbook, upload) {
			return errAssignedSnapshotUnavailable
		}
		return nil
	})
}

func writeAssignedSnapshotError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errAssignedSnapshotUnavailable):
		jsonapi.WriteError(c, http.StatusPreconditionFailed, "Precondition Failed", runnercontract.PlaybookSnapshotRerun)
	case errors.Is(err, errSnapshotClaimChanged):
		writeRunnerForbidden(c, err.Error())
	case errors.Is(err, storage.ErrNotFound):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The playbook snapshot is missing. Sync the playbook, then start a new job.")
	case errors.Is(err, storage.ErrObjectTooLarge):
		jsonapi.WriteError(c, http.StatusRequestEntityTooLarge, "Request Entity Too Large", oversizedPlaybookSnapshot)
	default:
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
	}
}
