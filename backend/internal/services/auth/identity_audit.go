// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"fmt"
	"sort"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// Identity audit actions (#1128, D6).
const (
	IdentityActionDeactivated = "identity.deactivated"
	IdentityActionReactivated = "identity.reactivated"
)

// identityInventoryRow is one live key of the user that an identity event reports.
type identityInventoryRow struct {
	ID       uuid.UUID
	OrgID    uuid.UUID
	Personal bool
	Class    string
	Member   bool
}

// identityInventorySQL lists, in one statement, the user's live keys bound to an organization: each
// key's organization (its own, or its team's, project's or pool's), whether it is personal (D1),
// its credential class, and whether the user belongs to that organization directly or through a team.
// The statement's snapshot is the inventory's cutoff (D4, In-flight work).
var identityInventorySQL = `SELECT api_keys.id AS id, o.org_id AS org_id,
	(` + apikey.PersonalKeyCondition + `) AS personal,
	CASE
		WHEN api_keys.is_org_token THEN 'organization_token'
		WHEN api_keys.is_team_token THEN 'team_token'
		WHEN api_keys.is_audit_token THEN 'audit_trail_token'
		WHEN api_keys.is_jit_token THEN 'jit_token'
		WHEN api_keys.is_agent_token THEN 'agent_token'
		ELSE 'launcher_token'
	END AS class,
	(EXISTS (SELECT 1 FROM organization_members om WHERE om.organization_id = o.org_id AND om.user_id = api_keys.user_id)
		OR EXISTS (SELECT 1 FROM teams mt JOIN team_members tm ON tm.team_id = mt.id
			WHERE mt.organization_id = o.org_id AND tm.user_id = api_keys.user_id)) AS member
FROM api_keys
LEFT JOIN teams t ON t.id = api_keys.team_id
LEFT JOIN projects p ON p.id = api_keys.project_id
LEFT JOIN agent_pools ap ON ap.id = api_keys.agent_pool_id
CROSS JOIN LATERAL (SELECT COALESCE(api_keys.organization_id, t.organization_id, p.organization_id, ap.organization_id) AS org_id) o
WHERE api_keys.user_id = ? AND (api_keys.expires_at IS NULL OR api_keys.expires_at > clock_timestamp())
	AND o.org_id IS NOT NULL
ORDER BY o.org_id, api_keys.id`

// identityInventoryTestHook runs right after a user's inventory statement; integration tests commit a
// credential there to prove the statement is the inventory's cutoff. Production never sets it.
var identityInventoryTestHook func(userID uuid.UUID)

// identityAuditor returns the function that writes a transition's events through recorder, inside the
// recording transaction (#1128, D6): one event per distinct organization in which the user, as a
// member, created a live organization credential, or to which a live personal key of theirs is bound;
// one platform event when there is none.
func identityAuditor(recorder coreaudit.Recorder) identityAuditFunc {
	return func(ctx context.Context, tx *gorm.DB, runID uuid.UUID, v repository.IdentityVerdict) error {
		events, err := identityEvents(tx, runID, v)
		if err != nil {
			return err
		}
		return recorder.WithTx(tx).RecordAll(ctx, events)
	}
}

func identityEvents(tx *gorm.DB, runID uuid.UUID, v repository.IdentityVerdict) ([]coreaudit.Event, error) {
	var rows []identityInventoryRow
	if err := tx.Raw(identityInventorySQL, models.JITMintedWithAgentToken, v.UserID).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("reading the identity event inventory of user %s: %w", v.UserID, err)
	}
	if identityInventoryTestHook != nil {
		identityInventoryTestHook(v.UserID)
	}
	type orgInventory struct {
		credentials []map[string]any
		personal    int
		member      bool
	}
	byOrg := map[uuid.UUID]*orgInventory{}
	for _, r := range rows {
		inv := byOrg[r.OrgID]
		if inv == nil {
			inv = &orgInventory{credentials: []map[string]any{}}
			byOrg[r.OrgID] = inv
		}
		inv.member = inv.member || r.Member
		if r.Personal {
			inv.personal++
		} else {
			inv.credentials = append(inv.credentials, map[string]any{"id": r.ID.String(), "class": r.Class})
		}
	}

	action := IdentityActionReactivated
	if v.State == models.IdentityStateDeactivated {
		action = IdentityActionDeactivated
	}
	zitadelState := ""
	if v.ZitadelState != nil {
		zitadelState = *v.ZitadelState
	}
	system, display := "system", "identity_sweep"
	ref := v.UserID.String()
	event := func(org *uuid.UUID, details map[string]any) coreaudit.Event {
		affected := v.UserID
		return coreaudit.Event{
			Action: action, Category: coreaudit.CategoryAuth, Phase: coreaudit.PhaseEvent,
			ResourceType: "user", ResourceRef: &ref, OrganizationID: org, Details: details,
			Initiator: map[string]any{"kind": "identity_sweep", "id": runID.String()},
			Meta:      coreaudit.Meta{ActorType: &system, ActorDisplay: &display, UserID: &affected},
		}
	}

	orgs := make([]uuid.UUID, 0, len(byOrg))
	for id, inv := range byOrg {
		if inv.personal > 0 || (inv.member && len(inv.credentials) > 0) {
			orgs = append(orgs, id)
		}
	}
	sort.Slice(orgs, func(i, j int) bool { return orgs[i].String() < orgs[j].String() })
	events := make([]coreaudit.Event, 0, len(orgs))
	for _, id := range orgs {
		inv := byOrg[id]
		details := map[string]any{"zitadel_state": zitadelState, "personal_keys_in_organization": inv.personal}
		if action == IdentityActionDeactivated {
			details["organization_credentials"] = inv.credentials
		}
		org := id
		events = append(events, event(&org, details))
	}
	if len(events) == 0 {
		events = append(events, event(nil, map[string]any{"zitadel_state": zitadelState}))
	}
	return events, nil
}
