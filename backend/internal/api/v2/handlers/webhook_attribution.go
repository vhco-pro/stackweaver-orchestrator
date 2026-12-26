// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// deliveryAttribution is who a webhook delivery belongs to (#938): the connections it reaches and
// their organizations. Several organizations can connect one GitHub App installation or one Azure
// DevOps organization, so a delivery is recorded once per organization, and each organization's
// event names only the resources it reached through its own connection.
type deliveryAttribution struct {
	// orgs are the organizations the delivery belongs to, each once, in connection order.
	orgs []uuid.UUID
	// orgOf maps a delivering connection to its organization.
	orgOf map[uuid.UUID]uuid.UUID
}

func newDeliveryAttribution(conns []models.VCSConnection) deliveryAttribution {
	a := deliveryAttribution{orgOf: map[uuid.UUID]uuid.UUID{}}
	seen := map[uuid.UUID]bool{}
	for _, c := range conns {
		if c.OrganizationID == uuid.Nil {
			continue
		}
		a.orgOf[c.ID] = c.OrganizationID
		if !seen[c.OrganizationID] {
			seen[c.OrganizationID] = true
			a.orgs = append(a.orgs, c.OrganizationID)
		}
	}
	return a
}

// installationAttribution is every organization's connection on a GitHub App installation. An
// installation nobody connected belongs to no organization. AUD-124: a delivery is attributed to
// the installation it was validated for, never to "the first workspace matching this repository
// name"; otherwise someone who installs the App on a same-named repository files their payloads
// into another organization's event log.
func (h *VCSAppInstallationHandlerV2) installationAttribution(installationID string) deliveryAttribution {
	if h.vcsConnectionRepo == nil || installationID == "" || installationID == "0" {
		return deliveryAttribution{}
	}
	conns, err := h.vcsConnectionRepo.ListByInstallationID(installationID)
	if err != nil {
		return deliveryAttribution{}
	}
	return newDeliveryAttribution(conns)
}

// adoAttribution is every Azure DevOps connection that has proven access to the delivery's Azure
// DevOps organization (adoConnectionTrusted). A connection that only names it is left out, so it
// receives none of that organization's events.
func (h *VCSAppInstallationHandlerV2) adoAttribution(adoOrg string) deliveryAttribution {
	if h.vcsConnectionRepo == nil || adoOrg == "" {
		return deliveryAttribution{}
	}
	conns, err := h.vcsConnectionRepo.ListByProviderAndAccountName(models.VCSProviderAzureDevOps, adoOrg)
	if err != nil {
		return deliveryAttribution{}
	}
	trusted := conns[:0]
	for i := range conns {
		if h.adoConnectionTrusted(context.Background(), &conns[i], adoOrg) {
			trusted = append(trusted, conns[i])
		}
	}
	return newDeliveryAttribution(trusted)
}

// orgTally is what a delivery reached in one organization.
type orgTally struct {
	workspaces []models.Workspace // each has a run at the delivered commit
	failed     []models.Workspace // matched, but their run could not be queued
	stale      []models.Workspace // matched, but their branch has left the delivered commit
	ansibleTally
}

// ansibleTally is what a push synced.
type ansibleTally struct {
	playbooks, inventories int
	failedPlaybooks        []string // the names of those matched whose sync could not be requested
}

func (t *ansibleTally) add(other ansibleTally) {
	t.playbooks += other.playbooks
	t.inventories += other.inventories
	t.failedPlaybooks = append(t.failedPlaybooks, other.failedPlaybooks...)
}

// withFailures adds the workspaces that got no run, and the playbooks whose sync could not be
// requested, to an event's status and message. A workspace whose branch has moved on is not a failure.
// They come first, because the Webhooks page reads the triggered workspaces from the message's end.
func (e *orgTally) withFailures(status, message string) (string, string) {
	names := func(workspaces []models.Workspace) string {
		out := make([]string, 0, len(workspaces))
		for _, ws := range workspaces {
			out = append(out, ws.Name)
		}
		return strings.Join(out, ", ")
	}
	var parts []string
	if n := len(e.failed); n > 0 {
		parts = append(parts, fmt.Sprintf("%d workspace(s) failed to queue: %s", n, names(e.failed)))
	}
	if n := len(e.failedPlaybooks); n > 0 {
		parts = append(parts, fmt.Sprintf("%d playbook(s) failed to sync: %s", n, strings.Join(e.failedPlaybooks, ", ")))
	}
	failed := len(parts) > 0
	if n := len(e.stale); n > 0 {
		parts = append(parts, fmt.Sprintf("%d workspace(s) not run, the branch is at another commit: %s", n, names(e.stale)))
	}
	if len(parts) == 0 {
		return status, message
	}
	if status != "ignored" {
		parts = append(parts, message)
	}
	if failed {
		status = "failed"
	}
	return status, strings.Join(parts, "; ")
}

// tallies groups what a delivery reached by organization.
type tallies map[uuid.UUID]*orgTally

func (a deliveryAttribution) tally(t tallies, conn *uuid.UUID) *orgTally {
	org := uuid.Nil
	if conn != nil {
		if o, ok := a.orgOf[*conn]; ok {
			org = o
		}
	}
	if t[org] == nil {
		t[org] = &orgTally{}
	}
	return t[org]
}

// addWorkspaces files each workspace under its connection's organization: those with a run at the
// delivered commit, those whose run could not be queued, and those whose branch has moved on.
func (a deliveryAttribution) addWorkspaces(t tallies, queued, failed, stale []models.Workspace) {
	for _, ws := range stale {
		e := a.tally(t, ws.VCSConnectionID)
		e.stale = append(e.stale, ws)
	}
	for _, ws := range queued {
		e := a.tally(t, ws.VCSConnectionID)
		e.workspaces = append(e.workspaces, ws)
	}
	for _, ws := range failed {
		e := a.tally(t, ws.VCSConnectionID)
		e.failed = append(e.failed, ws)
	}
}

// recordAttributed records the delivery once in each organization it belongs to, with that
// organization's own tally, or once without an organization when it belongs to none (the
// combined tally, which can then only hold resources no organization owns through this delivery).
func (h *VCSAppInstallationHandlerV2) recordAttributed(a deliveryAttribution, t tallies, summarize func(*orgTally) (status, message string),
	eventType, provider, repo, branch, commit string, responseCode int, payload string,
) {
	if len(a.orgs) == 0 {
		all := &orgTally{}
		for _, e := range t {
			all.workspaces = append(all.workspaces, e.workspaces...)
			all.failed = append(all.failed, e.failed...)
			all.stale = append(all.stale, e.stale...)
			all.add(e.ansibleTally)
		}
		status, message := summarize(all)
		h.recordWebhookEvent(nil, eventType, provider, repo, branch, commit, status, message, responseCode, payload)
		return
	}
	for _, org := range a.orgs {
		e := t[org]
		if e == nil {
			e = &orgTally{}
		}
		status, message := summarize(e)
		id := org
		h.recordWebhookEvent(&id, eventType, provider, repo, branch, commit, status, message, responseCode, payload)
	}
}

// fixedSummary records the same status and message in every organization, for a delivery that
// reached no resource at all.
func fixedSummary(status, message string) func(*orgTally) (string, string) {
	return func(*orgTally) (string, string) { return status, message }
}
