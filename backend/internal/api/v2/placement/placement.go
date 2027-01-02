// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package placement renders the placement record of a run, an Ansible job or a work item (#933, D4,
// AC77) as the read-only JSON:API attributes every native resource carries.
package placement

import (
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// Attributes is the placement record on the wire.
type Attributes struct {
	Attempt           int     `json:"attempt"`
	Driver            string  `json:"driver"`
	PlacementID       string  `json:"placement-id"`
	Image             string  `json:"image"`
	ImageDigest       string  `json:"image-digest"`
	ImageLevel        string  `json:"image-level"`
	IdentityBindingID *string `json:"identity-binding-id"`
	Node              string  `json:"node"`
	// QueueReason says why waiting work on a hosted pool has not started: hosted_capacity_cap or
	// no_hosted_capacity_in_group (#933, D9, AC56). On any pool it is workspace_locked for a run that
	// waits for its workspace's unlock (#1450), workspace_queue while an earlier run has the turn, or
	// workspace_apply_ending while an apply that ended may still be at work.
	// QueueCap and QueueInFlight give the hosted pool's cap (0 for unlimited) and its work in flight, null off a hosted pool.
	QueueReason  string `json:"queue-reason" doc:"Why the work has not started, or empty. hosted_capacity_cap and no_hosted_capacity_in_group are about the hosted pool. A run waits with workspace_locked for the unlock of its workspace, and with workspace_queue for the run before it. workspace_apply_ending means that a run is over while its apply may still be at work and keeps the workspace busy: blocked-by-run names it, on that run itself and on the run that waits."`
	BlockedByRun string `json:"blocked-by-run,omitempty" doc:"Current run ID when queue-reason is workspace_queue, and the ended run when it is workspace_apply_ending."`
	// LauncherSilentSince, BlockedUntil and RecoveryRequired describe an ended apply that keeps the workspace (WithApplyHold).
	LauncherSilentSince *string `json:"launcher-silent-since,omitempty" format:"date-time" doc:"Last sign of the launcher of the run in blocked-by-run, when that launcher was lost."`
	BlockedUntil        *string `json:"blocked-until,omitempty" format:"date-time" doc:"When the workspace is free at the latest. Omitted while an online launcher is still to confirm that the apply stopped, and with recovery-required."`
	RecoveryRequired    bool    `json:"recovery-required,omitempty" doc:"True when the state of a protected apply has to be recovered first. Neither time nor a force-cancel frees the workspace then."`
	QueueCap            *int    `json:"queue-cap"`
	QueueInFlight       *int    `json:"queue-in-flight"`
	// QueuePosition is the item's place in the hosted pool's queue, 1 for the next to start; null
	// off a hosted pool or once the item is not waiting.
	QueuePosition *int `json:"queue-position"`
	// ImagePull names a failing image and the reason while waiting or after failure.
	ImagePull string `json:"image-pull,omitempty" doc:"Image reference and reason while the work waits for a pull or when it fails because of the pull. Omitted otherwise."`
}

// QueueReasonWorkspaceLocked is the queue reason of a run that waits for its workspace's unlock.
const QueueReasonWorkspaceLocked = "workspace_locked"

// QueueReasonWorkspaceQueue identifies a run held behind the current run of its workspace.
const QueueReasonWorkspaceQueue = "workspace_queue"

// QueueReasonApplyEnding identifies a run that is over while its apply may still be at work and keeps the
// workspace: on that run itself, and on the run that waits for it.
const QueueReasonApplyEnding = "workspace_apply_ending"

// WithApplyHold adds the ended apply that keeps the workspace busy.
func WithApplyHold(a Attributes, hold *repository.EndedApplyHold) Attributes {
	if hold != nil {
		a.QueueReason, a.BlockedByRun = QueueReasonApplyEnding, hold.RunID
		a.LauncherSilentSince, a.BlockedUntil, a.RecoveryRequired = jsonapi.FormatTimePtr(hold.SilentSince), jsonapi.FormatTimePtr(hold.Until), hold.RecoveryRequired
	}
	return a
}

// QueueReader reads a pool's queue state with the deployment's default cap, as an item queued at
// queuedAt sees it (repository.HostedQueueAt).
type QueueReader func(pool uuid.UUID, defaultCap int, queuedAt time.Time) (repository.HostedQueueState, error)

// WithQueue adds the queue state of a hosted pool to a waiting item's attributes. Work that is
// not waiting, or waits on a customer pool, keeps them empty; a lookup that fails leaves them too.
func WithQueue(read QueueReader, a Attributes, pool *uuid.UUID, queuedAt time.Time, waiting bool) Attributes {
	if !waiting || pool == nil || read == nil {
		return a
	}
	st, err := read(*pool, settings.HostedDefaultMaxConcurrentJobs(os.Getenv), queuedAt)
	if err != nil || st.Group == "" {
		return a
	}
	a.QueueReason, a.QueueCap, a.QueueInFlight = st.Reason, &st.Cap, &st.InFlight
	if st.Position > 0 {
		a.QueuePosition = &st.Position
	}
	return a
}

// FromModel renders a stored placement with its attempt.
func FromModel(attempt int, p models.JobPlacement) Attributes {
	a := Attributes{
		Attempt: attempt, Driver: p.Driver, PlacementID: p.PlacementID, Image: p.Image,
		ImageDigest: p.ImageDigest, ImageLevel: p.ImageLevel, Node: p.Node,
	}
	if p.IdentityBindingID != nil {
		s := p.IdentityBindingID.String()
		a.IdentityBindingID = &s
	}
	return a
}

// ValidImagePull accepts only references and the driver's public reason vocabulary.
func ValidImagePull(p models.ImagePull) bool {
	if p == (models.ImagePull{}) {
		return true // explicit clear
	}
	if len(p.Image) > 1024 || (p.Image != "" && !settings.ValidImageReference(p.Image)) {
		return false
	}
	switch p.Reason {
	case "not found", "access refused", "registry not reachable", "pull failed", "no pull progress", "image not ready":
		return true
	}
	return false
}

// WithImagePull projects the launcher report for the resource's current lifecycle state.
func WithImagePull(a Attributes, p models.JobPlacement, active, failed bool) Attributes {
	if p.Identity != nil {
		pull := p.Identity.ImagePull
		if pull != nil && ((active && !pull.Failed) || (failed && pull.Failed)) {
			a.ImagePull = pull.Message(pull.Failed)
		}
	}
	return a
}

// WorkItemImagePull is the pull notice of a sync or configuration capture.
func WorkItemImagePull(item *models.WorkItem) string {
	return WithImagePull(Attributes{}, item.Placement, !item.Finished(), item.Status == models.WorkItemStatusFailed).ImagePull
}
