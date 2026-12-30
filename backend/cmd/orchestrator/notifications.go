// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/lanes"
	"github.com/michielvha/stackweaver/core/services/notification"
	"gorm.io/gorm"
)

// notificationsPerOrganization is how many runs or change requests one pass reads per organization.
const notificationsPerOrganization = 50

// newDeliveryLanes returns the lanes of one kind of delivery to the receivers organizations name: at
// most 16 organizations at once, each for a minute before it gives way to another. One item, all the
// receivers of a run's status or all the tasks of a stage, has five minutes.
func newDeliveryLanes() *lanes.Lanes { return lanes.New(16, time.Minute, 5*time.Minute) }

func newNotificationService(db *gorm.DB, cryptoService *crypto.CryptoService, redisQueue *queue.RedisQueue) *notification.Service {
	notifier := notification.NewService(repository.NewNotificationConfigurationRepository(db), cryptoService, os.Getenv("STACKWEAVER_APP_URL"))
	notifier.SetRunEmailRedis(redisQueue.Client())
	return notifier
}

// runNotifier delivers workspace and project notifications for runs whose status advanced past the
// last-notified status. The status is claimed before delivery, and a failed delivery is only logged by
// the notifier, so a broken endpoint cannot cause a retry storm.
type runNotifier struct {
	runs     *repository.RunRepository
	notifier *notification.Service
	lanes    *lanes.Lanes
}

// process starts the pending deliveries and returns without waiting for the receivers.
func (n *runNotifier) process(ctx context.Context) {
	pending, err := n.runs.ListRunsNeedingNotification(ctx, notificationsPerOrganization)
	if err != nil {
		logger.Warnf("notifications: list runs needing notification: %v", err)
		return
	}
	lanes.Serve(ctx, n.lanes, pending, n.notify)
}

func (n *runNotifier) notify(ctx context.Context, runID string) {
	run, claimed, err := n.runs.ClaimNotification(ctx, runID)
	if err != nil {
		logger.Warnf("notifications: %v", err)
		return
	}
	if !claimed {
		return
	}
	n.notifier.NotifyRun(ctx, notification.RunContext{
		RunID:          run.ID,
		WorkspaceID:    run.WorkspaceID,
		ProjectID:      run.Workspace.ProjectID,
		WorkspaceName:  run.Workspace.Name,
		Organization:   run.Workspace.Project.Organization.Name,
		OrganizationID: run.Workspace.Project.OrganizationID,
		Status:         run.Status,
		Operation:      run.Operation,
		Message:        run.Message,
		UpdatedAt:      run.UpdatedAt,
	})
}

// changeRequestNotifier delivers change_request:created to the notification configs of every team that
// can reach a new change request's workspace, once per change request, claimed before delivery as a
// run's status is.
type changeRequestNotifier struct {
	changeRequests *repository.ChangeRequestRepository
	rbac           *rbac.Service
	users          *repository.UserRepository
	notifier       *notification.Service
	lanes          *lanes.Lanes
}

// process starts the pending deliveries and returns without waiting for the receivers.
func (n *changeRequestNotifier) process(ctx context.Context) {
	pending, err := n.changeRequests.ListNeedingNotification(ctx, notificationsPerOrganization)
	if err != nil {
		logger.Warnf("notifications: list change requests needing notification: %v", err)
		return
	}
	lanes.Serve(ctx, n.lanes, pending, n.notify)
}

func (n *changeRequestNotifier) notify(ctx context.Context, id string) {
	cr, err := n.changeRequests.GetForNotification(ctx, id)
	if err != nil {
		logger.Warnf("notifications: %v", err)
		return
	}
	if cr.Workspace == nil {
		logger.Warnf("notifications: change request %s has no workspace loaded; skipping", cr.ID)
		return
	}
	teams, err := n.rbac.ListTeamsWithWorkspaceAccess(ctx,
		cr.Workspace.Project.OrganizationID, cr.Workspace.ProjectID, cr.WorkspaceID)
	if err != nil {
		// Not claimed: this is a lookup failure, not a delivery failure, so the request has not had
		// its chance to notify yet and is retried on the next pass.
		logger.Warnf("notifications: resolve teams for change request %s: %v", cr.ID, err)
		return
	}
	teamIDs := make([]uuid.UUID, 0, len(teams))
	for _, t := range teams {
		teamIDs = append(teamIDs, t.TeamID)
	}
	// TFE puts the filer's email in change_request_created_by.
	createdBy := cr.CreatedBy.String()
	if u, err := n.users.WithContext(ctx).GetByID(cr.CreatedBy); err == nil && u.Email != "" {
		createdBy = u.Email
	}
	claimed, err := n.changeRequests.ClaimNotification(ctx, cr.ID, cr.Workspace.ProjectID)
	if err != nil {
		logger.Warnf("notifications: %v", err)
		return
	}
	if !claimed {
		return
	}
	n.notifier.NotifyChangeRequest(ctx, notification.ChangeRequestContext{
		ProjectID:       cr.Workspace.ProjectID,
		ChangeRequestID: cr.ID,
		Subject:         cr.Subject,
		Message:         cr.Message,
		CreatedBy:       createdBy,
		CreatedAt:       cr.CreatedAt,
		WorkspaceID:     cr.WorkspaceID,
		WorkspaceName:   cr.Workspace.Name,
		Organization:    cr.Workspace.Project.Organization.Name,
	}, teamIDs)
}
