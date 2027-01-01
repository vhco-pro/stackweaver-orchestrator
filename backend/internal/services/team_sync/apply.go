// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package team_sync

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/michielvha/logger"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// SignIn is one sign-in through an identity provider: who signed in, what the provider said about
// their groups, and where that answer stands among the provider's other answers.
type SignIn struct {
	UserID uuid.UUID
	Answer Answer
	// ChangeDate is when Zitadel recorded the provider's answer, and IntentID breaks a tie. A zero
	// ChangeDate means the answer has no place in the order and is never applied.
	ChangeDate time.Time
	IntentID   string
	// ZitadelOrgID is the user's Zitadel organization, whose login providers decide who manages a
	// team that names none.
	ZitadelOrgID string
}

// LoginProviders lists the identity providers offered at sign-in to the users of a Zitadel
// organization.
type LoginProviders interface {
	LoginProviderIDs(ctx context.Context, zitadelOrgID string) ([]string, error)
}

// Outcome says how far Apply took an answer.
type Outcome string

const (
	OutcomeDisabled         Outcome = "disabled"          // team sync is off
	OutcomeUnordered        Outcome = "unordered"         // no provider or no change date: nothing written
	OutcomeSuperseded       Outcome = "superseded"        // an answer at least as new was already seen
	OutcomeNotAuthoritative Outcome = "not_authoritative" // recorded as seen, memberships untouched
	OutcomeApplied          Outcome = "applied"           // memberships follow the answer
)

// Result is what Apply did with an answer.
type Result struct {
	Outcome Outcome
	// Added and Removed count team memberships; OrganizationsLeft counts organization memberships
	// removed with the user's last team.
	Added, Removed, OrganizationsLeft int
	// SkippedOwners counts teams named owners that the answer or the user's memberships pointed at.
	SkippedOwners int
}

// Audit actions and the reasons a removal event gives.
const (
	actionMembershipRemoved    = "team_sync.membership_removed"
	actionOrgMembershipRemoved = "team_sync.org_membership_removed"

	removedNotInGroups        = "not_in_groups"
	removedAuthoritativeEmpty = "authoritative_empty"
)

// transactionLimit bounds each of Apply's two transactions on the server, whatever the caller's
// context does.
const transactionLimit = "5s"

const loginPolicyLimit = time.Second

// The stages hooks.afterCommit names.
const (
	stageFence = "fence"
	stageApply = "apply"
)

// hooks lets tests pause Apply and disturb its commits. Production leaves them nil.
type hooks struct {
	// inFence runs inside the fence transaction, before the fence is written.
	inFence func(tx *gorm.DB)
	// betweenTransactions runs after the fence committed and before the apply transaction begins.
	betweenTransactions func()
	// beforeCandidates runs inside the apply transaction, before the candidate teams are read.
	beforeCandidates func(tx *gorm.DB)
	// afterCandidates runs inside the apply transaction, after the candidate teams were read and
	// before any of them is locked.
	afterCandidates func(tx *gorm.DB)
	// afterLocks runs inside the apply transaction once the organizations and teams are locked.
	afterLocks func(tx *gorm.DB)
	// beforeCommit runs inside the apply transaction after its last write.
	beforeCommit func(tx *gorm.DB)
	// afterCommit sees each transaction's commit error and returns the one Apply acts on.
	afterCommit func(stage string, err error) error
}

// Apply makes the user's memberships follow one provider answer (D3). The answer first claims its
// place in the provider's order, in a transaction of its own, and changes memberships only when it
// is authoritative and still the newest when the second transaction holds the user's lock. An error
// means memberships are as they were or, after a commit whose acknowledgement was lost, fully
// applied; never in between.
func (s *Service) Apply(ctx context.Context, in SignIn) (Result, error) {
	if !s.config.Enabled {
		return Result{Outcome: OutcomeDisabled}, nil
	}
	if in.Answer.ProviderID == "" || in.ChangeDate.IsZero() || in.IntentID == "" {
		logger.Warnf("TeamSync - Answer %q for user %s has no provider or no change date; nothing recorded", in.IntentID, in.UserID)
		return Result{Outcome: OutcomeUnordered}, nil
	}
	fence := models.SSOGroupFence{
		UserID: in.UserID, ProviderID: in.Answer.ProviderID,
		AppliedChangeDate: in.ChangeDate, AppliedIntentID: in.IntentID,
	}

	var advanced bool
	if err := s.transaction(ctx, stageFence, func(tx *gorm.DB) error {
		if s.hooks.inFence != nil {
			s.hooks.inFence(tx)
		}
		var err error
		advanced, err = repository.NewSSOGroupRepository(tx).AdvanceFence(fence)
		return err
	}); err != nil {
		return Result{}, err
	}
	if !advanced {
		return Result{Outcome: OutcomeSuperseded}, nil
	}
	if !in.Answer.Authoritative {
		logger.Infof("TeamSync - Answer %q for user %s is not authoritative (%s); memberships unchanged", in.IntentID, in.UserID, in.Answer.Reason)
		return Result{Outcome: OutcomeNotAuthoritative}, nil
	}
	if s.hooks.betweenTransactions != nil {
		s.hooks.betweenTransactions()
	}

	groups := wantedGroups(in.Answer.Groups)
	names := slices.Collect(maps.Keys(groups))
	// A slice would expand into one SQL parameter per group, exceeding PostgreSQL's bind limit.
	groupArray := pgtype.Array[string]{
		Elements: names,
		Dims:     []pgtype.ArrayDimension{{Length: int32(len(names)), LowerBound: 1}}, //nolint:gosec // the groups of one provider response, far below 2^31
		Valid:    true,
	}
	sole := s.soleProvider(ctx, in, groupArray)

	res := Result{Outcome: OutcomeSuperseded}
	apply := func() error {
		return s.transaction(ctx, stageApply, func(tx *gorm.DB) error {
			var err error
			res, err = s.applyLocked(ctx, tx, in, fence, sole, groups, groupArray)
			return err
		})
	}
	err := apply()
	if errors.Is(err, errNeedSoleProvider) {
		// A team lost its provider mapping after the check above. The rollback released the
		// locks; the next attempt rechecks the fence.
		sole = s.readSoleProvider(ctx, in)
		err = apply()
	}
	if err != nil {
		return Result{}, err
	}
	if res.Outcome == OutcomeApplied {
		logger.Infof("TeamSync - Applied answer %q of provider %s to user %s: %d added, %d removed, %d organizations left",
			in.IntentID, in.Answer.ProviderID, in.UserID, res.Added, res.Removed, res.OrganizationsLeft)
	}
	return res, nil
}

// transaction runs fn in a READ COMMITTED transaction bounded by transactionLimit on the server.
func (s *Service) transaction(ctx context.Context, stage string, fn func(tx *gorm.DB) error) error {
	tx := s.db.WithContext(ctx).Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if tx.Error != nil {
		return fmt.Errorf("beginning the team sync %s transaction: %w", stage, tx.Error)
	}
	committed := false
	defer func() {
		if !committed {
			tx.Rollback()
		}
	}()
	// Reset, then set: the limit is this transaction's own, whatever the session's setting is (D3).
	for _, stmt := range []string{`SET LOCAL transaction_timeout = 0`, `SET LOCAL transaction_timeout = '` + transactionLimit + `'`} {
		if err := tx.Exec(stmt).Error; err != nil {
			return fmt.Errorf("bounding the team sync %s transaction: %w", stage, err)
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	committed = true
	err := tx.Commit().Error
	if s.hooks.afterCommit != nil {
		err = s.hooks.afterCommit(stage, err)
	}
	if err != nil {
		// The commit may have reached the database: the fence then stays advanced and a finished
		// apply stays applied. Nothing is retried; a later sign-in corrects what this one left.
		return fmt.Errorf("committing the team sync %s transaction: %w", stage, err)
	}
	return nil
}

// soleLookup is what is known about the sole login provider of the user's sign-in context.
type soleLookup struct {
	// id is the one login provider, or "" when there are none, several, or the list cannot be read.
	id string
	// done says id is the answer: the list was read, or is never read here. While it is false, a
	// team that names no provider cannot be judged.
	done bool
}

// errNeedSoleProvider ends an apply attempt that found a team without a provider before the login
// provider list was read.
var errNeedSoleProvider = errors.New("the login provider list is needed")

// soleProvider reads the sole login provider when some team that names no provider may take part.
// A team that names none is managed only by it, and only where the operator turned
// FollowSoleProvider on: off, the list is not read and "" makes every such team nobody's.
func (s *Service) soleProvider(ctx context.Context, in SignIn, groups pgtype.Array[string]) soleLookup {
	if !s.config.FollowSoleProvider || s.providers == nil {
		return soleLookup{done: true}
	}
	// Share a short deadline between the candidate check and the optional Zitadel read. Both
	// run before the write transaction so the read holds no locks and leaves time for named teams.
	ctx, cancel := loginPolicyContext(ctx)
	defer cancel()

	var needed bool
	if err := s.db.WithContext(ctx).Raw(`SELECT EXISTS (SELECT 1 `+candidateTeams+`
		AND p.team_id IS NULL AND t.name <> ?)`,
		in.UserID, groups, s.config.RemoveFromNonSSOTeams, models.OrganizationMemberSourceSSO,
		s.config.GroupOrganizations == nil, s.config.GroupOrganizations[in.Answer.ProviderID],
		models.TeamNameOwners, models.TeamNameOwners).Scan(&needed).Error; err != nil {
		logger.Warnf("TeamSync - Checking for unassigned teams for user %s: %v", in.UserID, err)
		return soleLookup{}
	}
	if !needed {
		return soleLookup{}
	}
	return s.readSoleProvider(ctx, in)
}

// readSoleProvider reads the login provider list within the short budget. A failed read is an
// answer too: teams without a provider are then left alone.
func (s *Service) readSoleProvider(ctx context.Context, in SignIn) soleLookup {
	ctx, cancel := loginPolicyContext(ctx)
	defer cancel()
	ids, err := s.providers.LoginProviderIDs(ctx, in.ZitadelOrgID)
	if err != nil {
		logger.Warnf("TeamSync - Reading the login providers for user %s failed; teams without a provider are left alone: %v", in.UserID, err)
		return soleLookup{done: true}
	}
	if len(ids) != 1 {
		return soleLookup{done: true}
	}
	return soleLookup{id: ids[0], done: true}
}

func loginPolicyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	budget := loginPolicyLimit
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/4)
	}
	return context.WithTimeout(ctx, budget)
}

// candidateTeams selects teams that can change a membership or that should be reported as
// skipped owners, within the answering provider's organization limit. A teamless synced
// organization membership still needs a managed team checked under lock before it can be removed.
// With a configured limit, an unlisted provider's empty organization list matches no rows.
const candidateTeams = `FROM teams t
	JOIN organizations o ON o.id = t.organization_id AND o.deleted_at IS NULL
	CROSS JOIN (SELECT ?::uuid AS user_id, ?::text[] AS groups, ?::boolean AS remove) a
	LEFT JOIN team_sso_providers p ON p.team_id = t.id
	LEFT JOIN team_members m ON m.team_id = t.id AND m.user_id = a.user_id
	LEFT JOIN organization_members om ON om.organization_id = t.organization_id AND om.user_id = a.user_id
	LEFT JOIN organization_member_sources src ON src.organization_member_id = om.id AND src.source = ?
	WHERE t.sso_team_id <> ''
	AND (? OR t.organization_id IN ?)
	AND (
		(t.sso_team_id = ANY(a.groups) AND (m.team_id IS NULL OR om.id IS NULL))
		OR (a.remove AND (
			(m.team_id IS NOT NULL AND t.sso_team_id <> ALL(a.groups))
			OR (src.organization_member_id IS NOT NULL AND NOT EXISTS (
				SELECT 1 FROM team_members tm JOIN teams mt ON mt.id = tm.team_id
				WHERE tm.user_id = a.user_id AND mt.organization_id = t.organization_id))
		))
		OR (t.name = ? AND (t.sso_team_id = ANY(a.groups) OR m.team_id IS NOT NULL OR src.organization_member_id IS NOT NULL))
	)`

// candidate is a team an answer may change, as read from its locked row.
type candidate struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	Name           string
	SSOTeamID      *string `gorm:"column:sso_team_id"`
	// Unassigned is set by the candidate read for a team that names no provider.
	Unassigned bool
}

func (c candidate) group() string {
	if c.SSOTeamID == nil {
		return ""
	}
	return *c.SSOTeamID
}

// applyLocked is the apply transaction. It takes its locks in one order, which every writer of
// these rows follows: the user's membership lock, the fence, the organizations by id, the teams by
// id, the user's organization memberships, then the team membership rows.
func (s *Service) applyLocked(ctx context.Context, tx *gorm.DB, in SignIn, fence models.SSOGroupFence, sole soleLookup, groups map[string]bool, groupArray pgtype.Array[string]) (Result, error) {
	userID, provider := in.UserID, in.Answer.ProviderID
	if err := repository.LockUserMemberships(tx, userID); err != nil {
		return Result{}, err
	}
	sso := repository.NewSSOGroupRepository(tx)
	held, err := sso.LockFence(fence)
	if err != nil {
		return Result{}, err
	}
	if !held {
		return Result{Outcome: OutcomeSuperseded}, nil
	}
	res := Result{Outcome: OutcomeApplied}

	if s.hooks.beforeCandidates != nil {
		s.hooks.beforeCandidates(tx)
	}

	// Discover changes before locking organizations and teams. In particular, a retained team
	// in another organization need not be locked for a removal here.
	var found []candidate
	if err := tx.Raw(`SELECT t.id, t.organization_id, t.name, t.sso_team_id, p.team_id IS NULL AS unassigned `+candidateTeams+`
		AND (p.provider_id = ? OR (p.team_id IS NULL AND ?))`,
		userID, groupArray, s.config.RemoveFromNonSSOTeams, models.OrganizationMemberSourceSSO,
		s.config.GroupOrganizations == nil, s.config.GroupOrganizations[provider],
		models.TeamNameOwners, provider, !sole.done || sole.id == provider).Scan(&found).Error; err != nil {
		return Result{}, fmt.Errorf("reading the teams answer %q may change: %w", in.IntentID, err)
	}
	if s.hooks.afterCandidates != nil {
		s.hooks.afterCandidates(tx)
	}
	orgIDs := map[uuid.UUID]bool{}
	mayJoin := map[uuid.UUID]bool{} // organizations where an organization membership may be inserted
	var teamIDs []uuid.UUID
	for _, c := range found {
		if c.Name == models.TeamNameOwners {
			continue // never locked: its members are managed by hand
		}
		if !sole.done && c.Unassigned {
			return Result{}, errNeedSoleProvider
		}
		teamIDs = append(teamIDs, c.ID)
		orgIDs[c.OrganizationID] = true
		if groups[c.group()] {
			mayJoin[c.OrganizationID] = true
		}
	}

	// Take the organization locks in ID order before locking any teams. An organization membership
	// insert is serialized with CreateInvitation's duplicate-email check. A removal takes the
	// weaker lock, which a settings edit of that organization does not hold up.
	var liveOrgIDs []uuid.UUID
	for _, id := range keys(orgIDs) {
		strength := "KEY SHARE"
		if mayJoin[id] {
			strength = "NO KEY UPDATE"
		}
		var live []uuid.UUID
		if err := tx.Raw(`SELECT id FROM organizations WHERE id = ? AND deleted_at IS NULL FOR `+strength, id).Scan(&live).Error; err != nil {
			return Result{}, fmt.Errorf("locking the organizations of answer %q: %w", in.IntentID, err)
		}
		liveOrgIDs = append(liveOrgIDs, live...)
	}
	// The locking read returns each team as last committed: a team deleted meanwhile is gone from
	// it, and a rename or a cleared group is seen.
	var locked []candidate
	if len(teamIDs) > 0 && len(liveOrgIDs) > 0 {
		if err := tx.Raw(`SELECT id, organization_id, name, sso_team_id FROM teams
			WHERE id IN ? AND organization_id IN ? ORDER BY id FOR SHARE`, teamIDs, liveOrgIDs).Scan(&locked).Error; err != nil {
			return Result{}, fmt.Errorf("locking the teams of answer %q: %w", in.IntentID, err)
		}
	}
	if s.hooks.afterLocks != nil {
		s.hooks.afterLocks(tx)
	}
	lockedIDs := make([]uuid.UUID, 0, len(locked))
	for _, c := range locked {
		lockedIDs = append(lockedIDs, c.ID)
	}
	mapped, err := sso.TeamProviders(lockedIDs)
	if err != nil {
		return Result{}, err
	}

	// Managed teams: still mapped to a group, not the owners team, and under this provider: by
	// their own mapping or, where the installation allows it, as the sole provider of the sign-in
	// context (sole is "" otherwise, which no provider equals).
	var managed []candidate
	managedOrgs := map[uuid.UUID]bool{}
	for _, c := range locked {
		if c.Name == models.TeamNameOwners || c.group() == "" {
			continue
		}
		p, named := mapped[c.ID]
		if !named && !sole.done {
			return Result{}, errNeedSoleProvider
		}
		if (named && p != provider) || (!named && sole.id != provider) {
			continue
		}
		managed = append(managed, c)
		managedOrgs[c.OrganizationID] = true
	}
	for _, c := range found {
		if c.Name == models.TeamNameOwners {
			res.SkippedOwners++
			logger.Warnf("TeamSync - Skipped the owners team of organization %s for user %s: owners are managed by hand", c.OrganizationID, userID)
		}
	}
	for _, c := range locked {
		if c.Name == models.TeamNameOwners {
			res.SkippedOwners++
			logger.Warnf("TeamSync - Skipped team %s, renamed to owners, for user %s: owners are managed by hand", c.ID, userID)
		}
	}

	// The user's organization memberships are locked before any team membership row, the order a
	// membership removal takes them in.
	memberOf := map[uuid.UUID]bool{}
	if len(managedOrgs) > 0 {
		var orgs []uuid.UUID
		if err := tx.Raw(`SELECT organization_id FROM organization_members
			WHERE user_id = ? AND organization_id IN ? ORDER BY organization_id FOR UPDATE`,
			userID, keys(managedOrgs)).Scan(&orgs).Error; err != nil {
			return Result{}, fmt.Errorf("locking the organization memberships of user %s: %w", userID, err)
		}
		for _, id := range orgs {
			memberOf[id] = true
		}
	}
	inTeam := map[uuid.UUID]bool{}
	if len(managed) > 0 {
		ids := make([]uuid.UUID, 0, len(managed))
		for _, c := range managed {
			ids = append(ids, c.ID)
		}
		var teams []uuid.UUID
		if err := tx.Raw(`SELECT team_id FROM team_members WHERE user_id = ? AND team_id IN ?`, userID, ids).Scan(&teams).Error; err != nil {
			return Result{}, fmt.Errorf("reading the team memberships of user %s: %w", userID, err)
		}
		for _, id := range teams {
			inTeam[id] = true
		}
	}

	// Additions, each with the organization membership it needs.
	var leaving []candidate
	for _, c := range managed {
		if !groups[c.group()] {
			if inTeam[c.ID] {
				leaving = append(leaving, c)
			}
			continue
		}
		if !memberOf[c.OrganizationID] {
			member := models.OrganizationMember{ID: uuid.New(), OrganizationID: c.OrganizationID, UserID: userID}
			if err := tx.Create(&member).Error; err != nil {
				return Result{}, fmt.Errorf("adding user %s to organization %s: %w", userID, c.OrganizationID, err)
			}
			if err := sso.MarkMembershipSynced(member.ID, provider); err != nil {
				return Result{}, err
			}
			memberOf[c.OrganizationID] = true
		}
		if !inTeam[c.ID] {
			if err := tx.Create(&models.TeamMember{TeamID: c.ID, UserID: userID}).Error; err != nil {
				return Result{}, fmt.Errorf("adding user %s to team %s: %w", userID, c.ID, err)
			}
			res.Added++
		}
	}

	var events []coreaudit.Event
	if s.config.RemoveFromNonSSOTeams {
		reason := removedNotInGroups
		if len(in.Answer.Groups) == 0 {
			reason = removedAuthoritativeEmpty
		}
		if len(leaving) > 0 {
			ids := make([]uuid.UUID, 0, len(leaving))
			for _, c := range leaving {
				ids = append(ids, c.ID)
			}
			// RETURNING names the rows this statement deleted: one event each, and none for a row
			// that was already gone.
			var removed []uuid.UUID
			if err := tx.Raw(`DELETE FROM team_members WHERE user_id = ? AND team_id IN ? RETURNING team_id`, userID, ids).Scan(&removed).Error; err != nil {
				return Result{}, fmt.Errorf("removing user %s from %d teams: %w", userID, len(ids), err)
			}
			for _, c := range leaving {
				if !slices.Contains(removed, c.ID) {
					continue
				}
				res.Removed++
				events = append(events, s.event(in, c.OrganizationID, actionMembershipRemoved, "team", c.ID, map[string]any{
					"user_id": userID.String(), "sso_team_id": c.group(), "provider_id": provider, "reason": reason,
				}))
			}
		}
		// Then the organization memberships sync created, whichever provider's answer it was, where
		// this provider manages a team and the user now has no team at all.
		if len(managedOrgs) > 0 {
			var left []uuid.UUID
			if err := tx.Raw(`DELETE FROM organization_members om
				USING organization_member_sources s
				WHERE s.organization_member_id = om.id AND s.source = ?
					AND om.user_id = ? AND om.organization_id IN ?
					AND NOT EXISTS (SELECT 1 FROM team_members m JOIN teams t ON t.id = m.team_id
						WHERE m.user_id = om.user_id AND t.organization_id = om.organization_id)
				RETURNING om.organization_id`,
				models.OrganizationMemberSourceSSO, userID, keys(managedOrgs)).Scan(&left).Error; err != nil {
				return Result{}, fmt.Errorf("removing the synced organization memberships of user %s: %w", userID, err)
			}
			slices.SortFunc(left, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
			for _, orgID := range left {
				if err := repository.NewAPIKeyRepository(tx).DeletePersonalOrganizationKeys(userID, orgID); err != nil {
					return Result{}, err
				}
				res.OrganizationsLeft++
				events = append(events, s.event(in, orgID, actionOrgMembershipRemoved, "organization", orgID, map[string]any{
					"user_id": userID.String(), "provider_id": provider,
				}))
			}
		}
	}

	// One batch after every membership write: a refused event rolls all of them back.
	if len(events) > 0 {
		if s.recorder == nil {
			return Result{}, fmt.Errorf("team sync has no audit recorder for %d removals", len(events))
		}
		if err := s.recorder.WithTx(tx).RecordAll(ctx, events); err != nil {
			return Result{}, fmt.Errorf("recording the removals of answer %q: %w", in.IntentID, err)
		}
	}
	if s.hooks.beforeCommit != nil {
		s.hooks.beforeCommit(tx)
	}
	return res, nil
}

// event is a removal event of D6: the system acted, on behalf of the sign-in's intent.
func (s *Service) event(in SignIn, orgID uuid.UUID, action, resourceType string, resource uuid.UUID, details map[string]any) coreaudit.Event {
	system, id := "system", resource.String()
	return coreaudit.Event{
		Action: action, ResourceType: resourceType, Category: coreaudit.CategoryResource, Phase: coreaudit.PhaseEvent,
		OrganizationID: &orgID, ResourceID: &id, ResourceRef: &id, Details: details,
		Initiator: map[string]any{"kind": "team_sync", "id": in.IntentID},
		Meta:      coreaudit.Meta{ActorType: &system},
	}
}

// wantedGroups is the answer's groups without the names no team can map to: empty ones, and ones
// with a NUL character, which PostgreSQL refuses in text.
func wantedGroups(groups []string) map[string]bool {
	out := make(map[string]bool, len(groups))
	for _, g := range groups {
		if g != "" && !strings.ContainsRune(g, 0) {
			out[g] = true
		}
	}
	return out
}

func keys(set map[uuid.UUID]bool) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return out
}
