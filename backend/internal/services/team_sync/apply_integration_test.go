// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package team_sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// The apply records audit events, which need the protected audit schema: every test runs in a copy
// of the package's migrated audit template.
func TestMain(m *testing.M) { os.Exit(audittest.Run(m)) }

const (
	p1 = "idp-one"
	p2 = "idp-two"
)

// t0 is the change date of the first answer of a test; later answers add to it.
var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

var syncAndRemove = Config{Enabled: true, RemoveFromNonSSOTeams: true}

// followSole is syncAndRemove on an installation whose operator lets a team without a provider
// follow the sole login provider of the user's sign-in context.
var followSole = Config{Enabled: true, RemoveFromNonSSOTeams: true, FollowSoleProvider: true}

// fakeProviders is the login provider list of the user's Zitadel organization.
type fakeProviders struct {
	ids   []string
	err   error
	asked []string
	stall bool
	onAsk func()
}

func (f *fakeProviders) LoginProviderIDs(ctx context.Context, zitadelOrgID string) ([]string, error) {
	f.asked = append(f.asked, zitadelOrgID)
	if f.onAsk != nil {
		f.onAsk()
	}
	if f.stall {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.ids, f.err
}

// rig is one test's database. Writes go through db and every assertion reads through check, a pool
// of its own, so a test never sees a change that did not commit.
type rig struct {
	t         *testing.T
	db, check *gorm.DB
	providers *fakeProviders
	intents   int
	// asSuperuser runs one statement in the rig's database as its superuser.
	asSuperuser func(stmt string)
}

func newRig(t *testing.T) *rig {
	t.Helper()
	af := audittest.New(t)
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	check, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatalf("connect the checking pool: %v", err)
	}
	// Two providers by default, so that a team without a provider is managed only where a test
	// says the sign-in context has one.
	asSuperuser := func(stmt string) {
		t.Helper()
		if err := af.Exec(name, audittest.Superuser, stmt); err != nil {
			t.Fatalf("as superuser: %v", err)
		}
	}
	return &rig{t: t, db: db, check: check, providers: &fakeProviders{ids: []string{p1, p2}}, asSuperuser: asSuperuser}
}

func (r *rig) create(rows ...any) {
	r.t.Helper()
	for _, row := range rows {
		if err := r.db.Create(row).Error; err != nil {
			r.t.Fatalf("seed %T: %v", row, err)
		}
	}
}

func (r *rig) org() models.Organization {
	r.t.Helper()
	o := models.Organization{ID: uuid.New(), Name: "ts-" + uuid.NewString()[:8]}
	r.create(&o)
	return o
}

// team creates a team; an empty group stores no sso_team_id and an empty provider no mapping.
func (r *rig) team(org models.Organization, name, group, provider string) models.Team {
	r.t.Helper()
	tm := models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: name}
	if group != "" {
		tm.SSOTeamID = &group
	}
	r.create(&tm)
	if provider != "" {
		r.create(&models.TeamSSOProvider{TeamID: tm.ID, ProviderID: provider})
	}
	return tm
}

func (r *rig) user() models.User {
	r.t.Helper()
	id := uuid.NewString()[:8]
	u := models.User{ID: uuid.New(), ZitadelSubject: "ts-" + id, Email: "ts-" + id + "@test.local"}
	r.create(&u)
	return u
}

func (r *rig) join(u models.User, teams ...models.Team) {
	r.t.Helper()
	for _, tm := range teams {
		r.create(&models.TeamMember{TeamID: tm.ID, UserID: u.ID})
	}
}

// member makes u a member of org: by hand when syncedBy is empty, otherwise as a sync of that
// provider would have.
func (r *rig) member(org models.Organization, u models.User, syncedBy string) {
	r.t.Helper()
	m := models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: u.ID}
	r.create(&m)
	if syncedBy != "" {
		r.create(&models.OrganizationMemberSource{OrganizationMemberID: m.ID, Source: models.OrganizationMemberSourceSSO, ProviderID: syncedBy})
	}
}

func (r *rig) svc(cfg Config) *Service {
	return NewService(cfg, r.db, svcaudit.New(r.db), r.providers)
}

// signIn is an authoritative answer from provider with these groups, newer than every answer the
// rig made before it.
func (r *rig) signIn(u models.User, provider string, groups ...string) SignIn {
	r.intents++
	return SignIn{
		UserID:       u.ID,
		Answer:       Answer{ProviderID: provider, Authoritative: true, Groups: groups},
		ChangeDate:   t0.Add(time.Duration(r.intents) * time.Minute),
		IntentID:     fmt.Sprintf("intent-%03d", r.intents),
		ZitadelOrgID: "zorg-" + u.ID.String(),
	}
}

func (r *rig) apply(s *Service, in SignIn) Outcome {
	r.t.Helper()
	res, err := s.Apply(r.t.Context(), in)
	if err != nil {
		r.t.Fatalf("apply %s: %v", in.IntentID, err)
	}
	return res.Outcome
}

func (r *rig) wantOutcome(s *Service, in SignIn, want Outcome) {
	r.t.Helper()
	if got := r.apply(s, in); got != want {
		r.t.Errorf("answer %s: outcome %q, want %q", in.IntentID, got, want)
	}
}

func (r *rig) inTeam(u models.User, tm models.Team) bool {
	r.t.Helper()
	var n int64
	if err := r.check.Model(&models.TeamMember{}).Where("team_id = ? AND user_id = ?", tm.ID, u.ID).Count(&n).Error; err != nil {
		r.t.Fatal(err)
	}
	return n > 0
}

// orgSource is the user's membership of org: "" for none, "manual", or "sso".
func (r *rig) orgSource(u models.User, org models.Organization) string {
	r.t.Helper()
	var rows []struct{ Source *string }
	if err := r.check.Raw(`SELECT s.source FROM organization_members m
		LEFT JOIN organization_member_sources s ON s.organization_member_id = m.id
		WHERE m.organization_id = ? AND m.user_id = ?`, org.ID, u.ID).Scan(&rows).Error; err != nil {
		r.t.Fatal(err)
	}
	switch {
	case len(rows) == 0:
		return ""
	case rows[0].Source == nil:
		return "manual"
	default:
		return *rows[0].Source
	}
}

func (r *rig) wantTeams(u models.User, in []models.Team, out []models.Team) {
	r.t.Helper()
	for _, tm := range in {
		if !r.inTeam(u, tm) {
			r.t.Errorf("the user is not in team %s, want a member", tm.Name)
		}
	}
	for _, tm := range out {
		if r.inTeam(u, tm) {
			r.t.Errorf("the user is in team %s, want no membership", tm.Name)
		}
	}
}

func (r *rig) wantOrg(u models.User, org models.Organization, want string) {
	r.t.Helper()
	if got := r.orgSource(u, org); got != want {
		r.t.Errorf("organization membership = %q, want %q", got, want)
	}
}

// events returns the team sync audit rows of an organization, oldest first.
func (r *rig) events(org models.Organization) []models.AuditLog {
	r.t.Helper()
	var rows []models.AuditLog
	if err := r.check.Where("organization_id = ? AND action LIKE 'team_sync.%'", org.ID).Order("created_at, id").Find(&rows).Error; err != nil {
		r.t.Fatal(err)
	}
	return rows
}

func (r *rig) fence(u models.User, provider string) (models.SSOGroupFence, bool) {
	r.t.Helper()
	var f models.SSOGroupFence
	err := r.check.Take(&f, "user_id = ? AND provider_id = ?", u.ID, provider).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return f, false
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return f, true
}

// AC-01: an authoritative empty list from P removes the user from every team P manages, by mapping
// or as the sole provider of the sign-in context, writes one event per removed membership, and
// leaves a team without a group alone. Applying the same answer again changes nothing.
func TestApply_AuthoritativeEmptyListRemovesManagedTeams(t *testing.T) {
	r := newRig(t)
	r.providers.ids = []string{p1}
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	b := r.team(org, "b", "grp-b", p1)
	c := r.team(org, "c", "grp-c", "")
	m := r.team(org, "manual", "", "")
	r.member(org, u, "")
	r.join(u, a, b, c, m)

	// Without the sole-provider setting the team without a provider is nobody's: two removals.
	other := r.user()
	r.member(org, other, "")
	r.join(other, a, b, c, m)
	r.wantOutcome(r.svc(syncAndRemove), r.signIn(other, p1), OutcomeApplied)
	r.wantTeams(other, []models.Team{c, m}, []models.Team{a, b})
	if n := len(r.events(org)); n != 2 {
		t.Fatalf("with the setting off got %d events, want the two teams that name the provider", n)
	}
	if len(r.providers.asked) != 0 {
		t.Errorf("with the setting off the provider list was read for %v", r.providers.asked)
	}

	s := r.svc(followSole)
	in := r.signIn(u, p1)
	r.wantOutcome(s, in, OutcomeApplied)

	r.wantTeams(u, []models.Team{m}, []models.Team{a, b, c})
	r.wantOrg(u, org, "manual")
	evs := r.events(org)[2:]
	if len(evs) != 3 {
		t.Fatalf("got %d team sync events for the user, want 3", len(evs))
	}
	var named []string
	for _, ev := range evs {
		if ev.Action != "team_sync.membership_removed" || ev.ResourceType != "team" || ev.ResourceID == nil || ev.ResourceRef == nil || *ev.ResourceID != *ev.ResourceRef {
			t.Errorf("event = action %q type %q id %v ref %v, want a team_sync.membership_removed on a team", ev.Action, ev.ResourceType, ev.ResourceID, ev.ResourceRef)
			continue
		}
		named = append(named, *ev.ResourceID)
		if ev.Phase != coreaudit.PhaseEvent || ev.Category != coreaudit.CategoryResource || ev.ActorType == nil || *ev.ActorType != "system" {
			t.Errorf("event phase %q category %q actor %v, want event, resource and system", ev.Phase, ev.Category, ev.ActorType)
		}
		if ev.Initiator["kind"] != "team_sync" || ev.Initiator["id"] != in.IntentID {
			t.Errorf("event initiator = %v, want team_sync and the intent id", ev.Initiator)
		}
		if ev.Details["user_id"] != u.ID.String() || ev.Details["provider_id"] != p1 || ev.Details["reason"] != "authoritative_empty" {
			t.Errorf("event details = %v, want the user, the provider and authoritative_empty", ev.Details)
		}
	}
	want := []string{a.ID.String(), b.ID.String(), c.ID.String()}
	slices.Sort(named)
	slices.Sort(want)
	if !slices.Equal(named, want) {
		t.Errorf("events name teams %v, want %v", named, want)
	}
	for _, ev := range evs {
		if ev.ResourceID != nil && *ev.ResourceID == a.ID.String() && ev.Details["sso_team_id"] != "grp-a" {
			t.Errorf("the event of team a names group %v, want grp-a", ev.Details["sso_team_id"])
		}
	}

	r.wantOutcome(s, in, OutcomeSuperseded)
	r.wantTeams(u, []models.Team{m}, []models.Team{a, b, c})
	if n := len(r.events(org)); n != 5 {
		t.Errorf("the same answer applied again left %d events, want the 5 from before", n)
	}
}

// AC-04: unset variables leave sync and removal off, and "true" in any case turns each on.
func TestConfigFromEnv(t *testing.T) {
	t.Setenv("ENABLE_OIDC_TEAM_SYNC", "")
	t.Setenv("OIDC_REMOVE_FROM_NON_SSO_TEAMS", "")
	if cfg, err := ConfigFromEnv(); err != nil || cfg.Enabled || cfg.RemoveFromNonSSOTeams {
		t.Errorf("unset variables give %+v, %v, want both off", cfg, err)
	}
	t.Setenv("ENABLE_OIDC_TEAM_SYNC", "TRUE")
	t.Setenv("OIDC_REMOVE_FROM_NON_SSO_TEAMS", "True")
	if cfg, err := ConfigFromEnv(); err != nil || !cfg.Enabled || !cfg.RemoveFromNonSSOTeams {
		t.Errorf("true in any case gives %+v, %v, want both on", cfg, err)
	}
}

// AC-04: with sync off nothing changes, not even the fence. With sync on and removal off an
// authoritative answer adds and removes nothing, a sync-created organization membership without a
// team included.
func TestApply_SyncOffAndRemovalOff(t *testing.T) {
	r := newRig(t)
	org, stranded, u := r.org(), r.org(), r.user()
	in := r.team(org, "in", "grp-in", p1)
	stale := r.team(org, "stale", "grp-stale", p1)
	r.team(stranded, "other", "grp-other", p1)
	r.member(org, u, "")
	r.member(stranded, u, p1)
	r.join(u, stale)

	off := r.signIn(u, p1, "grp-in")
	r.wantOutcome(r.svc(Config{RemoveFromNonSSOTeams: true}), off, OutcomeDisabled)
	r.wantTeams(u, []models.Team{stale}, []models.Team{in})
	if _, ok := r.fence(u, p1); ok {
		t.Error("an answer with sync off wrote a fence")
	}

	r.wantOutcome(r.svc(Config{Enabled: true}), r.signIn(u, p1, "grp-in"), OutcomeApplied)
	r.wantTeams(u, []models.Team{in, stale}, nil)
	r.wantOrg(u, stranded, "sso")
	if n := len(r.events(org)) + len(r.events(stranded)); n != 0 {
		t.Errorf("removal off wrote %d events, want none", n)
	}
}

// AC-05: sync creates the organization membership it needs and marks it, and removes it again, with
// one event, once the user has no team left in that organization.
func TestApply_CreatesAndRemovesTheOrganizationMembership(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	s := r.svc(syncAndRemove)

	r.wantOutcome(s, r.signIn(u, p1, "grp-a"), OutcomeApplied)
	r.wantTeams(u, []models.Team{a}, nil)
	r.wantOrg(u, org, "sso")
	var source models.OrganizationMemberSource
	if err := r.check.Take(&source, "organization_member_id IN (?)", r.check.Model(&models.OrganizationMember{}).Select("id").Where("user_id = ?", u.ID)).Error; err != nil || source.ProviderID != p1 {
		t.Errorf("membership source = %+v (%v), want provider %s", source, err, p1)
	}

	personal := models.APIKey{Kind: models.APIKeyKindOrg, UserID: &u.ID, OrganizationID: &org.ID, Name: "personal"}
	organizationKey := models.APIKey{Kind: models.APIKeyKindOrg, UserID: &u.ID, OrganizationID: &org.ID, Name: "organization", IsOrgToken: true}
	r.create(&personal)
	r.create(&organizationKey)

	in := r.signIn(u, p1)
	r.wantOutcome(s, in, OutcomeApplied)
	r.wantTeams(u, nil, []models.Team{a})
	r.wantOrg(u, org, "")
	var keys []uuid.UUID
	if err := r.check.Model(&models.APIKey{}).Where("id IN ?", []uuid.UUID{personal.ID, organizationKey.ID}).Pluck("id", &keys).Error; err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != organizationKey.ID {
		t.Errorf("keys left after removing membership = %v, want only the organization token", keys)
	}

	evs := r.events(org)
	if len(evs) != 2 {
		t.Fatalf("got %d events, want a team and an organization removal", len(evs))
	}
	var orgEvents int
	for _, ev := range evs {
		if ev.Action != "team_sync.org_membership_removed" {
			continue
		}
		orgEvents++
		if ev.ResourceType != "organization" || ev.ResourceID == nil || *ev.ResourceID != org.ID.String() || ev.ResourceRef == nil || *ev.ResourceRef != org.ID.String() {
			t.Errorf("organization event resource = %q %v, want the organization", ev.ResourceType, ev.ResourceID)
		}
		if ev.Details["user_id"] != u.ID.String() || ev.Details["provider_id"] != p1 {
			t.Errorf("organization event details = %v, want the user and the provider", ev.Details)
		}
		if ev.Initiator["id"] != in.IntentID {
			t.Errorf("organization event initiator = %v, want the intent", ev.Initiator)
		}
	}
	if orgEvents != 1 {
		t.Errorf("got %d organization removal events, want 1", orgEvents)
	}
}

// AC-05: a sync-created membership that already has no team is removed by any provider that manages
// a team of that organization, whichever provider created it, and survives where the answer's
// provider manages none. A membership made by hand survives the removal of the user's last team, and
// a synced one survives while a team is left.
func TestApply_StrandedOrganizationMemberships(t *testing.T) {
	r := newRig(t)
	u := r.user()
	own, others, unmanaged, manual, kept, nobodys := r.org(), r.org(), r.org(), r.org(), r.org(), r.org()
	// An organization whose only team with a group ID names no provider: with the sole-provider
	// setting off no answer manages it, so it gives no provider a say over a membership there.
	r.providers.ids = []string{p1}
	r.team(nobodys, "t", "grp-nobodys", "")
	r.member(nobodys, u, p1)
	r.team(own, "t", "grp-own", p1)
	r.team(others, "t", "grp-others", p1)
	r.team(unmanaged, "t", "grp-unmanaged", p2)
	last := r.team(manual, "t", "grp-manual", p1)
	r.team(kept, "t", "grp-kept", p1)
	byHand := r.team(kept, "by-hand", "", "")
	r.member(own, u, p1)
	r.member(others, u, p2)
	r.member(unmanaged, u, p2)
	r.member(manual, u, "")
	r.member(kept, u, p1)
	r.join(u, byHand, last)

	r.wantOutcome(r.svc(syncAndRemove), r.signIn(u, p1), OutcomeApplied)

	// The hand-made membership outlives the user's last team there.
	r.wantTeams(u, nil, []models.Team{last})
	r.wantOrg(u, own, "")
	r.wantOrg(u, others, "")
	r.wantOrg(u, unmanaged, "sso")
	r.wantOrg(u, manual, "manual")
	r.wantOrg(u, kept, "sso")
	r.wantOrg(u, nobodys, "sso")
	r.wantTeams(u, []models.Team{byHand}, nil)
	for _, o := range []models.Organization{own, others} {
		if evs := r.events(o); len(evs) != 1 || evs[0].Action != "team_sync.org_membership_removed" {
			t.Errorf("organization %s has events %v, want one organization removal", o.Name, len(evs))
		}
	}
	for _, o := range []models.Organization{unmanaged, kept, nobodys} {
		if n := len(r.events(o)); n != 0 {
			t.Errorf("organization %s has %d events, want none", o.Name, n)
		}
	}
	if evs := r.events(manual); len(evs) != 1 || evs[0].Action != "team_sync.membership_removed" {
		t.Errorf("the organization with the hand-made membership has %d events, want the one team removal", len(evs))
	}
}

// AC-05: someone added by hand to a mapped team follows the provider's next authoritative answer.
func TestApply_RemovesAHandAddedMemberOfAMappedTeam(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	b := r.team(org, "b", "grp-b", p1)
	r.member(org, u, "")
	r.join(u, a)

	r.wantOutcome(r.svc(syncAndRemove), r.signIn(u, p1, "grp-b"), OutcomeApplied)

	r.wantTeams(u, []models.Team{b}, []models.Team{a})
	r.wantOrg(u, org, "manual")
	evs := r.events(org)
	if len(evs) != 1 || evs[0].Details["reason"] != "not_in_groups" || *evs[0].ResourceID != a.ID.String() {
		t.Errorf("events = %d, want one not_in_groups removal of team a", len(evs))
	}
}

// AC-05: a team membership without its organization membership, as an earlier release could leave
// one, is left alone with removal off, gains the organization membership from an answer with its
// group, and is removed by an authoritative answer without it.
func TestApply_TeamMembershipWithoutOrganizationMembership(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	r.join(u, a)

	r.wantOutcome(r.svc(Config{Enabled: true}), r.signIn(u, p1), OutcomeApplied)
	r.wantTeams(u, []models.Team{a}, nil)
	r.wantOrg(u, org, "")

	r.wantOutcome(r.svc(syncAndRemove), r.signIn(u, p1, "grp-a"), OutcomeApplied)
	r.wantTeams(u, []models.Team{a}, nil)
	r.wantOrg(u, org, "sso")

	other := r.user()
	r.join(other, a)
	r.wantOutcome(r.svc(syncAndRemove), r.signIn(other, p1, "grp-elsewhere"), OutcomeApplied)
	r.wantTeams(other, nil, []models.Team{a})
	r.wantOrg(other, org, "")
	if evs := r.events(org); len(evs) != 1 || evs[0].Action != "team_sync.membership_removed" {
		t.Errorf("got %d events, want the one team removal", len(evs))
	}
}

// AC-08: a team with a group and no provider follows no provider, whatever the sign-in context
// lists, and the list is not even read. Where the operator turned the sole-provider setting on, it is
// managed only when the list holds exactly one provider and it is the answer's. Otherwise no answer
// adds to it, removes from it or creates an organization membership for it.
func TestApply_TeamWithoutProviderNeedsASoleProvider(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     Config
		ids     []string
		err     error
		managed bool
	}{
		{"setting off, the sole provider is the answer's", syncAndRemove, []string{p1}, nil, false},
		{"setting off, two providers", syncAndRemove, []string{p1, p2}, nil, false},
		{"setting off, an unreadable list", syncAndRemove, nil, errors.New("zitadel is down"), false},
		{"the sole provider is the answer's", followSole, []string{p1}, nil, true},
		{"two providers", followSole, []string{p1, p2}, nil, false},
		{"another sole provider", followSole, []string{p2}, nil, false},
		{"an empty list", followSole, nil, nil, false},
		{"an unreadable list", followSole, nil, errors.New("zitadel is down"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.providers.ids, r.providers.err = tc.ids, tc.err
			org, memberOrg, joiner, member := r.org(), r.org(), r.user(), r.user()
			open := r.team(org, "open", "grp-open", "")
			held := r.team(memberOrg, "held", "grp-held", "")
			r.member(memberOrg, member, "")
			r.join(member, held)
			s := r.svc(tc.cfg)

			in := r.signIn(joiner, p1, "grp-open")
			r.wantOutcome(s, in, OutcomeApplied)
			r.wantOutcome(s, r.signIn(member, p1), OutcomeApplied)

			if got := r.inTeam(joiner, open); got != tc.managed {
				t.Errorf("the user with the group is a member = %v, want %v", got, tc.managed)
			}
			wantOrg := ""
			if tc.managed {
				wantOrg = "sso"
			}
			r.wantOrg(joiner, org, wantOrg)
			if got := r.inTeam(member, held); got == tc.managed {
				t.Errorf("the member without the group is still a member = %v, want %v", got, !tc.managed)
			}
			if tc.cfg.FollowSoleProvider && !slices.Contains(r.providers.asked, in.ZitadelOrgID) {
				t.Errorf("the provider list was read for %v, want the user's Zitadel organization %s", r.providers.asked, in.ZitadelOrgID)
			}
			if !tc.cfg.FollowSoleProvider && len(r.providers.asked) != 0 {
				t.Errorf("with the setting off the provider list was read for %v", r.providers.asked)
			}
		})
	}
}

func TestApply_OptionalLoginPolicyDoesNotBlockNamedRevocation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unassigned  bool
		wantLookups int
	}{
		{name: "only explicitly mapped teams"},
		{name: "an unassigned membership also needs evaluation", unassigned: true, wantLookups: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			org, user := r.org(), r.user()
			named := r.team(org, "named", "named-group", p1)
			r.member(org, user, p1)
			r.join(user, named)
			otherOrg := r.org()
			unassigned := r.team(otherOrg, "unassigned", "unassigned-group", "")
			if tc.unassigned {
				r.member(otherOrg, user, p1)
				r.join(user, unassigned)
			}
			r.providers.stall = true
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			res, err := r.svc(followSole).Apply(ctx, r.signIn(user, p1))
			if n := len(r.providers.asked); n != tc.wantLookups {
				t.Errorf("login policy read %d times, want %d", n, tc.wantLookups)
			}
			if err != nil || res.Outcome != OutcomeApplied || res.Removed != 1 || res.OrganizationsLeft != 1 {
				t.Fatalf("applying with a stalled login policy: result %+v, error %v", res, err)
			}
			r.wantTeams(user, nil, []models.Team{named})
			r.wantOrg(user, org, "")
			if tc.unassigned {
				r.wantTeams(user, []models.Team{unassigned}, nil)
				r.wantOrg(user, otherOrg, "sso")
			}
		})
	}
}

// A team whose provider ID is cleared while the answer is applied follows the sole provider from
// that write on, although no team needed the login provider list when the apply began. The list is
// read with no lock held.
func TestApply_ProviderClearedDuringTheApplyReadsTheLoginPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(s *Service, edit func(*gorm.DB))
	}{
		{"before the candidate read", func(s *Service, edit func(*gorm.DB)) { s.hooks.beforeCandidates = edit }},
		{"between the candidate read and the team lock", func(s *Service, edit func(*gorm.DB)) { s.hooks.afterCandidates = edit }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.providers.ids = []string{p1}
			org, user := r.org(), r.user()
			team := r.team(org, "team", "grp-team", p1)
			r.member(org, user, p1)
			r.join(user, team)
			r.providers.onAsk = func() {
				if err := r.check.Transaction(func(tx *gorm.DB) error {
					return tx.Exec(`SELECT id FROM teams WHERE id = ? FOR UPDATE NOWAIT`, team.ID).Error
				}); err != nil {
					t.Errorf("the team was locked while the login policy was read: %v", err)
				}
			}
			s := r.svc(followSole)
			tc.hook(s, func(*gorm.DB) {
				r.exec(r.db, `DELETE FROM team_sso_providers WHERE team_id = ?`, team.ID)
			})

			res := r.mustApply(s, r.signIn(user, p1))
			if res.Outcome != OutcomeApplied || res.Removed != 1 || res.OrganizationsLeft != 1 {
				t.Errorf("apply result = %+v, want one team and one organization removal", res)
			}
			if n := len(r.providers.asked); n != 1 {
				t.Errorf("login policy read %d times, want 1", n)
			}
			r.wantTeams(user, nil, []models.Team{team})
		})
	}
}

// A group name PostgreSQL cannot store matches no team and does not stop the rest of the answer.
func TestApply_GroupNameWithNULDoesNotStopRevocation(t *testing.T) {
	r := newRig(t)
	org, user := r.org(), r.user()
	kept := r.team(org, "kept", "grp-kept", p1)
	removed := r.team(org, "removed", "grp-removed", p1)
	r.member(org, user, p1)
	r.join(user, kept, removed)

	res := r.mustApply(r.svc(followSole), r.signIn(user, p1, "grp-kept", "bad\x00name"))
	if res.Outcome != OutcomeApplied || res.Removed != 1 {
		t.Errorf("apply result = %+v, want one removal", res)
	}
	r.wantTeams(user, []models.Team{kept}, []models.Team{removed})
}

func TestApply_LargeAuthoritativeGroupList(t *testing.T) {
	r := newRig(t)
	org, user := r.org(), r.user()
	const addedGroup = "comma, quote \" and backslash \\"
	added := r.team(org, "added", addedGroup, p1)
	removed := r.team(org, "removed", "omitted", p1)
	r.member(org, user, p1)
	r.join(user, removed)
	groups := make([]string, 65_536)
	groups[0] = addedGroup
	for i := 1; i < len(groups); i++ {
		groups[i] = strconv.FormatInt(int64(i), 36)
	}
	body, err := json.Marshal(map[string]any{"idpInformation": map[string]any{
		"idpId": p1, "rawInformation": map[string]any{"groups": groups},
	}})
	if err != nil {
		t.Fatal(err)
	}
	in := r.signIn(user, p1)
	in.Answer = ClassifyIntent(body, nil)
	if !in.Answer.Authoritative || len(in.Answer.Groups) != len(groups) {
		t.Fatalf("classifier returned %d groups, reason %q", len(in.Answer.Groups), in.Answer.Reason)
	}
	res := r.mustApply(r.svc(syncAndRemove), in)
	if res.Added != 1 || res.Removed != 1 {
		t.Fatalf("apply result = %+v, want one addition and one removal", res)
	}
	r.wantTeams(user, []models.Team{added}, []models.Team{removed})
}

// AC-06: an answer from another provider neither adds to nor removes from a team that names one,
// also when that other provider is the only one of the sign-in context. A stored empty group is no
// mapping.
func TestApply_OtherProviderLeavesANamedTeamAlone(t *testing.T) {
	r := newRig(t)
	r.providers.ids = []string{p2}
	org, joiner, member := r.org(), r.user(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	blank := r.team(org, "blank", "", "")
	if err := r.db.Exec(`UPDATE teams SET sso_team_id = '' WHERE id = ?`, blank.ID).Error; err != nil {
		t.Fatal(err)
	}
	r.member(org, member, "")
	r.join(member, a, blank)
	s := r.svc(syncAndRemove)

	r.wantOutcome(s, r.signIn(joiner, p2, "grp-a", ""), OutcomeApplied)
	r.wantOutcome(s, r.signIn(member, p2), OutcomeApplied)

	r.wantTeams(joiner, nil, []models.Team{a, blank})
	r.wantOrg(joiner, org, "")
	r.wantTeams(member, []models.Team{a, blank}, nil)
}

// AC-09: an answer older than one already seen from the same provider changes nothing, whether the
// newer one was authoritative or not; equal change dates order by intent id; fences are per provider.
func TestApply_OlderAnswerChangesNothing(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	other := r.team(org, "other", "grp-other", p2)
	s := r.svc(syncAndRemove)
	older, newer := r.signIn(u, p1, "grp-a"), r.signIn(u, p1)

	r.wantOutcome(s, newer, OutcomeApplied)
	r.wantOutcome(s, older, OutcomeSuperseded)
	r.wantTeams(u, nil, []models.Team{a})
	r.wantOrg(u, org, "")

	// A newer answer that is not authoritative still supersedes.
	unsure := r.signIn(u, p1)
	unsure.Answer = Answer{ProviderID: p1, Reason: ReasonMissing}
	late := r.signIn(u, p1, "grp-a")
	late.ChangeDate = unsure.ChangeDate.Add(-time.Second)
	r.wantOutcome(s, unsure, OutcomeNotAuthoritative)
	r.wantOutcome(s, late, OutcomeSuperseded)
	r.wantTeams(u, nil, []models.Team{a})

	// Equal change dates: the greater intent id is the newer answer.
	tie := r.signIn(u, p1)
	first := tie
	first.IntentID, first.Answer.Groups = "intent-a", []string{"grp-a"}
	second := tie
	second.IntentID = "intent-b"
	r.wantOutcome(s, second, OutcomeApplied)
	r.wantOutcome(s, first, OutcomeSuperseded)
	r.wantTeams(u, nil, []models.Team{a})

	// The first answer of another provider applies although it is older than the first provider's fence.
	early := r.signIn(u, p2, "grp-other")
	early.ChangeDate = t0.Add(-time.Hour)
	r.wantOutcome(s, early, OutcomeApplied)
	r.wantTeams(u, []models.Team{other}, nil)
}

// AC-09: an answer without a provider or without a change date writes no fence, so an older answer
// that has both and arrives later still applies.
func TestApply_UnorderedAnswerWritesNoFence(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	a := r.team(org, "a", "grp-a", p1)
	s := r.svc(syncAndRemove)
	keyed := r.signIn(u, p1, "grp-a")

	undated := r.signIn(u, p1)
	undated.ChangeDate = time.Time{}
	r.wantOutcome(s, undated, OutcomeUnordered)
	nameless := r.signIn(u, "")
	nameless.Answer = Answer{Reason: ReasonNoProvider}
	r.wantOutcome(s, nameless, OutcomeUnordered)
	if _, ok := r.fence(u, p1); ok {
		t.Error("an answer without an order wrote a fence")
	}

	r.wantOutcome(s, keyed, OutcomeApplied)
	r.wantTeams(u, []models.Team{a}, nil)
}

// AC-09: an older answer paused between its fence and its apply applies nothing once a newer one
// advanced the fence, whether that newer one applied, was not authoritative or rolled back.
func TestApply_PausedOlderAnswerAppliesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		newer func(r *rig, s *Service, in SignIn)
	}{
		{"the newer answer applied", func(r *rig, s *Service, in SignIn) { r.wantOutcome(s, in, OutcomeApplied) }},
		{"the newer answer was not authoritative", func(r *rig, s *Service, in SignIn) {
			in.Answer = Answer{ProviderID: p1, Reason: ReasonOverage}
			r.wantOutcome(s, in, OutcomeNotAuthoritative)
		}},
		{"the newer answer's apply rolled back", func(r *rig, _ *Service, in SignIn) {
			failing := NewService(syncAndRemove, r.db, failingRecorder{}, r.providers)
			if _, err := failing.Apply(r.t.Context(), in); err == nil {
				r.t.Error("the apply with a failing recorder returned no error")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			org, u := r.org(), r.user()
			a := r.team(org, "a", "grp-a", p1)
			gone := r.team(org, "gone", "grp-gone", p1)
			r.member(org, u, "")
			r.join(u, gone)
			older, newer := r.signIn(u, p1, "grp-a", "grp-gone"), r.signIn(u, p1)
			s := r.svc(syncAndRemove)
			paused := r.svc(syncAndRemove)
			paused.hooks.betweenTransactions = func() { tc.newer(r, s, newer) }

			r.wantOutcome(paused, older, OutcomeSuperseded)

			r.wantTeams(u, nil, []models.Team{a})
			if f, ok := r.fence(u, p1); !ok || f.AppliedIntentID != newer.IntentID {
				t.Errorf("the fence holds %q, want the newer answer %q", f.AppliedIntentID, newer.IntentID)
			}
		})
	}
}

// failingRecorder refuses every event, as a full disk or a broken audit chain would.
type failingRecorder struct{}

func (failingRecorder) Record(context.Context, coreaudit.Event) error {
	return errors.New("audit is down")
}

func (failingRecorder) RecordAll(context.Context, []coreaudit.Event) error {
	return errors.New("audit is down")
}
func (f failingRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return f }

// AC-12: when the audit insert fails, the apply rolls back whole: memberships stay as they were, no
// event is stored, and the fence stays advanced.
func TestApply_AuditFailureRollsTheApplyBack(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	gone := r.team(org, "gone", "grp-gone", p1)
	added := r.team(org, "added", "grp-added", p1)
	r.member(org, u, "")
	r.join(u, gone)
	in := r.signIn(u, p1, "grp-added")

	if _, err := NewService(syncAndRemove, r.db, failingRecorder{}, r.providers).Apply(t.Context(), in); err == nil {
		t.Fatal("the apply with a failing recorder returned no error")
	}

	r.wantTeams(u, []models.Team{gone}, []models.Team{added})
	if n := len(r.events(org)); n != 0 {
		t.Errorf("a rolled back apply left %d events", n)
	}
	if f, ok := r.fence(u, p1); !ok || f.AppliedIntentID != in.IntentID {
		t.Error("the fence did not stay advanced after the apply rolled back")
	}
}

// AC-12: an audit insert that fails after an earlier one of the same batch succeeded rolls the whole
// apply back with the real recorder: no membership changes, no event of the batch is stored, and
// the audit chain heads are as they were. The fence stays advanced.
func TestApply_SecondAuditInsertFailureLeavesNoEvent(t *testing.T) {
	r := newRig(t)
	org, u := r.org(), r.user()
	gone := r.team(org, "gone", "grp-gone", p1)
	r.member(org, u, p1)
	r.join(u, gone)
	// The team removal is the batch's first event and the organization removal its second.
	r.asSuperuser(`CREATE FUNCTION refuse_org_removal() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.action = 'team_sync.org_membership_removed' THEN RAISE EXCEPTION 'refused by the test'; END IF;
			RETURN NEW;
		END $$`)
	r.asSuperuser(`CREATE TRIGGER refuse_org_removal BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION refuse_org_removal()`)
	heads := func() string {
		var out string
		if err := r.check.Raw(`SELECT coalesce(json_agg(h ORDER BY h::text)::text, '') FROM audit_chain_heads h`).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := heads()
	in := r.signIn(u, p1)

	if _, err := r.svc(syncAndRemove).Apply(t.Context(), in); err == nil {
		t.Fatal("the apply returned no error although its second audit insert was refused")
	}

	r.wantTeams(u, []models.Team{gone}, nil)
	r.wantOrg(u, org, "sso")
	if n := len(r.events(org)); n != 0 {
		t.Errorf("a rolled back apply left %d events, the first of its batch included", n)
	}
	if after := heads(); after != before {
		t.Errorf("the audit chain heads changed although the batch rolled back:\n%s\n%s", before, after)
	}
	if f, ok := r.fence(u, p1); !ok || f.AppliedIntentID != in.IntentID {
		t.Error("the fence did not stay advanced after the apply rolled back")
	}
}

// AC-09 and AC-12 (R-13 F-03): a commit whose acknowledgement is lost has still committed. After
// the fence's, the answer applies nothing and no retry of it can; after the apply's, the memberships
// and their events are stored whole.
func TestApply_LostCommitAcknowledgement(t *testing.T) {
	lost := errors.New("connection reset before the commit was acknowledged")
	for _, stage := range []string{stageFence, stageApply} {
		t.Run(stage, func(t *testing.T) {
			r := newRig(t)
			org, u := r.org(), r.user()
			gone := r.team(org, "gone", "grp-gone", p1)
			r.member(org, u, "")
			r.join(u, gone)
			in := r.signIn(u, p1)
			s := r.svc(syncAndRemove)
			s.hooks.afterCommit = func(at string, err error) error {
				if at == stage && err == nil {
					return lost
				}
				return err
			}

			if _, err := s.Apply(t.Context(), in); !errors.Is(err, lost) {
				t.Fatalf("apply returned %v, want the lost acknowledgement", err)
			}

			if f, ok := r.fence(u, p1); !ok || f.AppliedIntentID != in.IntentID {
				t.Error("the fence is not at the answer")
			}
			applied := stage == stageApply
			if got := !r.inTeam(u, gone); got != applied {
				t.Errorf("the membership was removed = %v, want %v", got, applied)
			}
			wantEvents := 0
			if applied {
				wantEvents = 1
			}
			if n := len(r.events(org)); n != wantEvents {
				t.Errorf("got %d events, want %d", n, wantEvents)
			}
			r.wantOutcome(r.svc(syncAndRemove), in, OutcomeSuperseded)
			if n := len(r.events(org)); n != wantEvents {
				t.Errorf("a retry of the same answer left %d events, want %d", n, wantEvents)
			}
		})
	}
}

// AC-11: sync never adds to or removes from the team named owners, whether it carries a mapping
// from before the upgrade or is a mapped team that was renamed, and it reports the skip.
func TestApply_NeverTouchesTheOwnersTeam(t *testing.T) {
	r := newRig(t)
	r.providers.ids = []string{p1}
	legacy, renamed, owner, joiner := r.org(), r.org(), r.user(), r.user()
	mapped := r.team(legacy, "owners", "grp-owners", "")
	named := r.team(renamed, "devs", "grp-devs", p1)
	unassigned := r.team(legacy, "unassigned", "grp-unassigned", "")
	if err := r.db.Model(&models.Team{}).Where("id = ?", named.ID).Update("name", "owners").Error; err != nil {
		t.Fatal(err)
	}
	r.member(legacy, owner, "")
	r.member(renamed, owner, "")
	r.join(owner, mapped, named, unassigned)
	s := r.svc(followSole)

	res, err := s.Apply(t.Context(), r.signIn(owner, p1))
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedOwners != 2 {
		t.Errorf("the empty answer skipped %d owners teams, want 2", res.SkippedOwners)
	}
	r.wantTeams(owner, []models.Team{mapped, named}, []models.Team{unassigned})

	res, err = s.Apply(t.Context(), r.signIn(joiner, p1, "grp-owners", "grp-devs", "grp-unassigned"))
	if err != nil {
		t.Fatal(err)
	}
	if res.SkippedOwners != 2 {
		t.Errorf("the answer with the owners groups skipped %d owners teams, want 2", res.SkippedOwners)
	}
	r.wantTeams(joiner, []models.Team{unassigned}, []models.Team{mapped, named})
	r.wantOrg(joiner, legacy, "sso")
	r.wantOrg(joiner, renamed, "")
}

// AC-15: a team with a provider and no group is never changed by any answer.
func TestApply_ProviderWithoutGroupChangesNothing(t *testing.T) {
	r := newRig(t)
	org, u, joiner := r.org(), r.user(), r.user()
	never := r.team(org, "never", "", p1)
	cleared := r.team(org, "cleared", "grp-cleared", p1)
	if err := r.db.Model(&models.Team{}).Where("id = ?", cleared.ID).Update("sso_team_id", nil).Error; err != nil {
		t.Fatal(err)
	}
	r.member(org, u, "")
	r.join(u, never, cleared)
	s := r.svc(syncAndRemove)

	r.wantOutcome(s, r.signIn(u, p1), OutcomeApplied)
	r.wantOutcome(s, r.signIn(u, p1, "grp-cleared", "something"), OutcomeApplied)
	r.wantOutcome(s, r.signIn(joiner, p1, "grp-cleared"), OutcomeApplied)

	r.wantTeams(u, []models.Team{never, cleared}, nil)
	r.wantTeams(joiner, nil, []models.Team{never, cleared})
	if n := len(r.events(org)); n != 0 {
		t.Errorf("got %d events, want none", n)
	}
}
