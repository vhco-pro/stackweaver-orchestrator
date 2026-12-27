// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/models"
)

// installationConnections are every organization's connections on a GitHub App installation. An
// installation nobody connected has none. AUD-124: a delivery belongs to the installation it was
// validated for, never to "the first workspace matching this repository name"; otherwise someone
// who installs the App on a same-named repository files their payloads into another organization's
// event log.
func (h *VCSAppInstallationHandlerV2) installationConnections(installationID string) []models.VCSConnection {
	if h.vcsConnectionRepo == nil || installationID == "" || installationID == "0" {
		return nil
	}
	conns, err := h.vcsConnectionRepo.ListByInstallationID(installationID)
	if err != nil {
		logger.Errorf("webhook: listing the connections of installation %s: %v", installationID, err)
		return nil
	}
	return conns
}

// recordGitHubDelivery stamps the connections on the installation a verified delivery came from.
func (h *VCSAppInstallationHandlerV2) recordGitHubDelivery(ctx context.Context, payload []byte) {
	var delivery struct {
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	if h.vcsHealthRepo == nil || json.Unmarshal(payload, &delivery) != nil {
		return
	}
	h.recordDelivery(ctx, h.installationConnections(strconv.FormatInt(delivery.Installation.ID, 10)))
}

func (h *VCSAppInstallationHandlerV2) recordDelivery(ctx context.Context, conns []models.VCSConnection) {
	if h.vcsHealthRepo == nil {
		return
	}
	if err := h.vcsHealthRepo.RecordWebhook(ctx, idsOf(conns)); err != nil {
		logger.Warnf("webhook: %v", err)
	}
}

// stagePullHead prevents a poll from dispatching an obsolete revision while a webhook queues plans.
// Calling the returned function rolls the checkpoint back so polling can retry a dispatch failure.
func (h *VCSAppInstallationHandlerV2) stagePullHead(ctx context.Context, conns []models.VCSConnection, repo string, number int, revision string) func() {
	if h.vcsPollRepo == nil {
		return func() {}
	}
	restore, err := h.vcsPollRepo.StagePullHead(ctx, idsOf(conns), repo, number, revision)
	if err != nil {
		logger.Warnf("webhook: %v", err)
		return func() {}
	}
	return func() {
		if err := restore(); err != nil {
			logger.Warnf("webhook: %v", err)
		}
	}
}

func idsOf(conns []models.VCSConnection) []uuid.UUID {
	ids := make([]uuid.UUID, len(conns))
	for i := range conns {
		ids[i] = conns[i].ID
	}
	return ids
}

// adoConnections are every Azure DevOps connection that has proven access to the delivery's Azure
// DevOps organization (adoConnectionTrusted). A connection that only names it is left out, so it
// receives none of that organization's events.
func (h *VCSAppInstallationHandlerV2) adoConnections(adoOrg string) []models.VCSConnection {
	if h.vcsConnectionRepo == nil || adoOrg == "" {
		return nil
	}
	conns, err := h.vcsConnectionRepo.ListByProviderAndAccountName(models.VCSProviderAzureDevOps, adoOrg)
	if err != nil {
		logger.Errorf("webhook: listing the connections of Azure DevOps organization %s: %v", adoOrg, err)
		return nil
	}
	trusted := conns[:0]
	for i := range conns {
		if h.adoConnectionTrusted(context.Background(), &conns[i], adoOrg) {
			trusted = append(trusted, conns[i])
		}
	}
	return trusted
}

// deliveryOverhead is what a waiting delivery holds beside its payload.
const deliveryOverhead = 64 << 10

// tooManyDeliveries is what the sender and the event log of a refused delivery are told.
const tooManyDeliveries = "too many earlier deliveries are still being processed; send this one again"

// admitPush takes room for a push delivery, which updated the branch of each change, as admit does.
func (h *VCSAppInstallationHandlerV2) admitPush(c *gin.Context, d *vcsdispatch.Dispatcher, changes []vcsdispatch.PushChange) (release func(), admitted bool) {
	var workspaces []models.Workspace
	for i := range changes {
		matched, err := d.PushedWorkspaces(changes[i].Provider, changes[i].Repository, changes[i].Branch, changes[i].Branch == changes[i].DefaultBranch)
		if err != nil {
			logger.Errorf("Finding the workspaces of %s@%s: %v", changes[i].Repository, changes[i].Branch, err)
		}
		workspaces = append(workspaces, matched...)
	}
	first := &changes[0]
	return h.admit(c, d, first.Targets, workspaces, len(first.Payload), vcsdispatch.Event{
		Type: "push", Provider: first.Provider, Repository: first.Repository, Branch: first.Branch, Commit: first.Commit, DefaultBranch: first.DefaultBranch,
	})
}

// admitPullRequest takes room for a pull request delivery, as admit does.
func (h *VCSAppInstallationHandlerV2) admitPullRequest(c *gin.Context, d *vcsdispatch.Dispatcher, change *vcsdispatch.PullRequestChange) (release func(), admitted bool) {
	workspaces, err := d.PullRequestWorkspaces(change.Provider, change.Repository, change.BaseBranch, change.BaseBranch == change.DefaultBranch)
	if err != nil {
		logger.Errorf("Finding the workspaces of %s@%s: %v", change.Repository, change.BaseBranch, err)
	}
	return h.admit(c, d, change.Targets, workspaces, len(change.Payload), vcsdispatch.Event{
		Type: "pull_request", Provider: change.Provider, Repository: change.Repository, Branch: change.BaseBranch, Commit: change.HeadCommit,
		DefaultBranch: change.DefaultBranch,
	})
}

// admit takes room in memory for a delivery whose captures for workspaces may have to wait, until release is
// called. When the organizations of the workspaces it reaches through targets, or this replica, hold too much
// already it refuses the whole delivery: it records event, answers 503 and returns admitted false. Nothing
// else may be stored of the delivery before, so that a poll still finds what it brought.
func (h *VCSAppInstallationHandlerV2) admit(c *gin.Context, d *vcsdispatch.Dispatcher, targets []vcsdispatch.Target, workspaces []models.Workspace,
	size int, event vcsdispatch.Event,
) (release func(), admitted bool) {
	orgOf, conns := map[uuid.UUID]string{}, map[uuid.UUID]bool{}
	for i := range targets {
		conn := &targets[i].Connection
		orgOf[conn.ID], conns[conn.ID] = conn.OrganizationID.String(), true
	}
	var orgs []string
	for _, ws := range d.KeepWorkspaces(workspaces, conns) {
		if org := orgOf[*ws.VCSConnectionID]; !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
	}
	if len(orgs) == 0 {
		return func() {}, true
	}
	release, admitted = h.held.Take(int64(size)+deliveryOverhead, orgs...)
	if !admitted {
		logger.Warnf("Refused a %s delivery of %d bytes for %s: %s", event.Provider, size, event.Repository, tooManyDeliveries)
		event.Source, event.ResponseCode = models.VCSChangeSourceWebhook, http.StatusServiceUnavailable
		d.Refused(targets, event, tooManyDeliveries)
		apierror.QueueRefused(c, http.StatusServiceUnavailable, tooManyDeliveries)
	}
	return release, admitted
}

// readWebhookPayload reads the body of a delivery, which its route limits. It answers a body that is too
// large, or that cannot be read, and then returns false.
func readWebhookPayload(c *gin.Context) ([]byte, bool) {
	payload, err := c.GetRawData()
	if err == nil {
		return payload, true
	}
	logger.Errorf("Failed to read webhook payload: %v", err)
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		jsonapi.WriteBodyTooLarge(c)
	} else {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to read webhook payload")
	}
	return nil, false
}
