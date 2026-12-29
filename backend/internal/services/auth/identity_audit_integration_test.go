// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// The identity sweep's audit events through the real recorder, on a throwaway database migrated as the
// API starts (#1128, D6, AC-07, AC-22): a sweep reads every key owner and the lease is a singleton, so
// these tests never touch the shared database.

type auditRig struct {
	db       *gorm.DB
	repo     *repository.UserIdentityRepository
	keys     *apikey.Service
	zit      *fakeZitadel
	logs     *logLines
	sweep    *IdentitySweep
	recorder coreaudit.Recorder
}

func newAuditRig(t *testing.T) *auditRig {
	t.Helper()
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Fatal("TEST_DATABASE_URL is not set: these tests create a throwaway database on that server")
	}
	db := dbtest.Throwaway(t, "sw_idaudit_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err := schema.Migrate(t.Context(), db, schema.Options{}); err != nil {
		t.Fatalf("migrating: %v", err)
	}
	r := &auditRig{
		db: db, repo: repository.NewUserIdentityRepository(db), zit: newFakeZitadel(), logs: &logLines{},
		keys:     apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db)),
		recorder: svcaudit.New(db),
	}
	r.sweep = NewIdentitySweep(r.repo, r.zit, r.recorder, time.Minute, testMaxStaleness)
	r.sweep.logf, r.sweep.warnf = r.logs.logf, r.logs.logf
	t.Cleanup(r.sweep.Stop)
	return r
}

// sweepOnce runs one sweep under a fresh lease: the previous sweep's token is released first.
func (r *auditRig) sweepOnce(t *testing.T) {
	t.Helper()
	r.sweep.mu.Lock()
	r.sweep.hasStart = false
	r.sweep.mu.Unlock()
	done := r.sweep.poll(t.Context())
	if done == nil {
		t.Fatalf("no sweep started:\n%s", r.logs.all())
	}
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("the sweep did not finish")
	}
}

func (r *auditRig) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := r.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
}

func (r *auditRig) user(t *testing.T, subject string) models.User {
	t.Helper()
	u := models.User{ID: uuid.New(), Email: subject + "@example.test", Username: subject, ZitadelSubject: subject}
	r.create(t, &u)
	return u
}

func (r *auditRig) org(t *testing.T) models.Organization {
	t.Helper()
	o := models.Organization{ID: uuid.New(), Name: "idaudit-" + uuid.NewString()[:8]}
	r.create(t, &o)
	return o
}

func must(t *testing.T) func(k *models.APIKey, _ string, err error) *models.APIKey {
	return func(k *models.APIKey, _ string, err error) *models.APIKey {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
}

// events returns the identity events of a user, by organization ("platform" for none).
func (r *auditRig) events(t *testing.T, userID uuid.UUID, action string) map[string][]models.AuditLog {
	t.Helper()
	var rows []models.AuditLog
	if err := r.db.Where("action = ? AND resource_ref = ?", action, userID.String()).Find(&rows).Error; err != nil {
		t.Fatalf("reading events: %v", err)
	}
	out := map[string][]models.AuditLog{}
	for _, e := range rows {
		k := "platform"
		if e.OrganizationID != nil {
			k = e.OrganizationID.String()
		}
		out[k] = append(out[k], e)
	}
	return out
}

func classes(t *testing.T, e models.AuditLog) []string {
	t.Helper()
	raw, ok := e.Details["organization_credentials"].([]any)
	if !ok {
		t.Fatalf("organization_credentials is %T", e.Details["organization_credentials"])
	}
	var out []string
	for _, c := range raw {
		m, _ := c.(map[string]any)
		out = append(out, fmt.Sprint(m["class"]))
	}
	sort.Strings(out)
	return out
}

func number(e models.AuditLog, key string) float64 {
	n, _ := e.Details[key].(float64)
	return n
}

// refusal answers through authentication's decision whether userID's key is refused.
func (r *auditRig) refusal(t *testing.T, key *models.APIKey) string {
	t.Helper()
	s := &Service{}
	s.SetAPIKeyService(r.keys)
	s.SetIdentityStore(r.repo, testMaxStaleness)
	return s.identityRefusal(t.Context(), key, *key.UserID)
}

// failSecond is a recorder whose transaction recorder inserts the first event of a batch and then
// fails, as an insert failing part way through a transition's events would.
type failSecond struct {
	inner coreaudit.Recorder
	tx    *gorm.DB
}

func (f failSecond) Record(ctx context.Context, ev coreaudit.Event) error {
	return f.RecordAll(ctx, []coreaudit.Event{ev})
}

func (f failSecond) RecordAll(ctx context.Context, events []coreaudit.Event) error {
	if err := f.inner.WithTx(f.tx).RecordAll(ctx, events[:1]); err != nil {
		return err
	}
	return errors.New("injected failure on the second identity insert")
}

func (f failSecond) WithTx(tx *gorm.DB) coreaudit.Recorder { return failSecond{inner: f.inner, tx: tx} }

// TestIdentityAudit_EventsPerOrganization covers AC-07: one event per distinct affected organization
// with the listed classes and counts, a failure part way through a transition's events leaving no
// transition and no event, the retry writing each event once, the same for reactivation, a platform
// event for a user with no organization, and the inventory's cutoff.
func TestIdentityAudit_EventsPerOrganization(t *testing.T) {
	r := newAuditRig(t)
	mk := must(t)
	u := r.user(t, "idaudit-u")
	o1, o2, o3, o4 := r.org(t), r.org(t), r.org(t), r.org(t)
	team2 := models.Team{ID: uuid.New(), OrganizationID: o2.ID, Name: "t2"}
	team3 := models.Team{ID: uuid.New(), OrganizationID: o3.ID, Name: "t3"}
	pool3 := models.AgentPool{ID: uuid.New(), OrganizationID: o3.ID, Name: "p3"}
	r.create(t, &models.OrganizationMember{OrganizationID: o1.ID, UserID: u.ID},
		&team2, &models.TeamMember{TeamID: team2.ID, UserID: u.ID},
		&models.OrganizationMember{OrganizationID: o3.ID, UserID: u.ID}, &team3, &pool3)

	// O1: a direct member with a personal key there.
	o1Key := mk(r.keys.CreateAPIKey(u.ID, "o1", []string{"org:" + o1.ID.String() + ":read"}, nil))
	// O2: a member through a team, who created that team's token.
	mk(r.keys.CreateTeamToken(u.ID, team2.ID, o2.ID, nil))
	// O3: one credential of each class, a just-in-time token minted with an agent token (listed) and one
	// minted with a personal key (counted, not listed).
	mk(r.keys.CreateOrganizationToken(u.ID, o3.ID, nil))
	mk(r.keys.CreateTeamToken(u.ID, team3.ID, o3.ID, nil))
	mk(r.keys.CreateAuditTrailToken(u.ID, o3.ID, nil))
	mk(r.keys.CreateAgentToken(u.ID, pool3.ID, o3.ID, "agent"))
	mk(r.keys.CreateRunnerToken(u.ID, uuid.New(), o3.ID, pool3.ID, "launcher"))
	mk(r.keys.CreateJITToken(t.Context(), u.ID, pool3.ID, o3.ID, time.Hour, models.JITMintedWithAgentToken))
	mk(r.keys.CreateJITToken(t.Context(), u.ID, pool3.ID, o3.ID, time.Hour, models.JITMintedWithPersonal))
	// O4: a personal key bound to an organization the user is not a member of (they left it).
	r.create(t, &models.OrganizationMember{OrganizationID: o4.ID, UserID: u.ID})
	mk(r.keys.CreateAPIKey(u.ID, "o4", []string{"org:" + o4.ID.String() + ":read"}, nil))
	if err := r.db.Where("organization_id = ? AND user_id = ?", o4.ID, u.ID).Delete(&models.OrganizationMember{}).Error; err != nil {
		t.Fatal(err)
	}
	// A user token belongs to no organization and is counted in none.
	mk(r.keys.CreateUserToken(u.ID, "cli", nil))
	r.zit.set(u.ZitadelSubject, "USER_STATE_ACTIVE")

	// A user with no organization, credential or bound key: one platform event.
	v := r.user(t, "idaudit-v")
	mk(r.keys.CreateUserToken(v.ID, "cli", nil))
	r.zit.set(v.ZitadelSubject, "USER_STATE_ACTIVE")
	r.sweepOnce(t) // both recorded active: no transition, no event

	// A recorder failing on the second identity insert leaves no transition and no event.
	r.sweep.audit = identityAuditor(failSecond{inner: r.recorder})
	r.zit.set(u.ZitadelSubject, "USER_STATE_INACTIVE")
	r.zit.set(v.ZitadelSubject, "USER_STATE_LOCKED")
	r.sweepOnce(t)
	if !r.logs.has("recording failed for user " + u.ID.String()) {
		t.Errorf("no recording failed line for %s:\n%s", u.ID, r.logs.all())
	}
	if n := len(r.events(t, u.ID, IdentityActionDeactivated)); n != 0 {
		t.Fatalf("a failed recording left events in %d scopes", n)
	}
	if st, _ := r.repo.Standing(t.Context(), u.ID); st.State != models.IdentityStateActive {
		t.Fatalf("a failed recording left the state %q", st)
	}
	if reason := r.refusal(t, o1Key); reason != "" {
		t.Errorf("the personal key was refused under the prior active verdict: %s", reason)
	}

	// The retry, with a credential committed after the inventory statement and before the commit.
	var late *models.APIKey
	// The sweep records other users at the same time, so only u's own statement counts.
	identityInventoryTestHook = func(userID uuid.UUID) {
		if userID == u.ID && late == nil {
			late = mk(r.keys.CreateAgentToken(u.ID, pool3.ID, o3.ID, "late"))
		}
	}
	t.Cleanup(func() { identityInventoryTestHook = nil })
	r.sweep.audit = identityAuditor(r.recorder)
	// An ordinary audit write to O1 holds O1's chain lock until the recording is seen waiting for it.
	ordinary := r.db.Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
	o1ID, ordinaryRef := o1.ID, "ordinary-"+uuid.NewString()[:8]
	if err := r.recorder.WithTx(ordinary).Record(t.Context(), coreaudit.Event{
		Action: "workspace.updated", ResourceType: "workspace", Category: coreaudit.CategoryResource,
		OrganizationID: &o1ID, ResourceRef: &ordinaryRef,
	}); err != nil {
		ordinary.Rollback()
		t.Fatalf("the ordinary write: %v", err)
	}
	r.sweep.mu.Lock()
	r.sweep.hasStart = false
	r.sweep.mu.Unlock()
	done := r.sweep.poll(t.Context())
	if done == nil {
		ordinary.Rollback()
		t.Fatal("no sweep started")
	}
	waited := false
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var n int64
		r.db.Raw(`SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
			WHERE NOT l.granted AND d.datname = current_database()`).Scan(&n)
		if n == 0 {
			r.db.Raw(`SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&n)
		}
		if n > 0 {
			waited = true
			break
		}
	}
	if err := ordinary.Commit().Error; err != nil {
		t.Errorf("the ordinary write did not commit: %v", err)
	}
	<-done
	identityInventoryTestHook = nil
	if !waited {
		t.Error("the recording was never seen waiting for O1's chain lock")
	}
	var ordinaryRows int64
	r.db.Model(&models.AuditLog{}).Where("resource_ref = ?", ordinaryRef).Count(&ordinaryRows)
	if ordinaryRows != 1 {
		t.Errorf("the ordinary write stored %d rows, want 1", ordinaryRows)
	}

	got := r.events(t, u.ID, IdentityActionDeactivated)
	for _, o := range []models.Organization{o1, o2, o3, o4} {
		if n := len(got[o.ID.String()]); n != 1 {
			t.Errorf("organization %s has %d deactivation events, want 1", o.Name, n)
		}
	}
	if len(got) != 4 {
		t.Errorf("deactivation events in %d scopes, want 4: %v", len(got), got)
	}
	e3 := got[o3.ID.String()][0]
	want := []string{"agent_token", "audit_trail_token", "jit_token", "launcher_token", "organization_token", "team_token"}
	if c := classes(t, e3); fmt.Sprint(c) != fmt.Sprint(want) {
		t.Errorf("O3 lists %v, want %v", c, want)
	}
	for _, c := range e3.Details["organization_credentials"].([]any) {
		if late != nil && c.(map[string]any)["id"] == late.ID.String() {
			t.Error("a credential committed after the inventory statement is listed")
		}
	}
	if n := number(e3, "personal_keys_in_organization"); n != 1 {
		t.Errorf("O3 personal_keys_in_organization = %v, want 1 (the personal just-in-time token)", n)
	}
	if n := number(got[o4.ID.String()][0], "personal_keys_in_organization"); n != 1 {
		t.Errorf("O4 personal_keys_in_organization = %v, want 1", n)
	}
	if s := got[o1.ID.String()][0].Details["zitadel_state"]; s != "USER_STATE_INACTIVE" {
		t.Errorf("zitadel_state = %v", s)
	}
	e := got[o1.ID.String()][0]
	if e.Category != coreaudit.CategoryAuth || e.Phase != coreaudit.PhaseEvent || e.ResourceType != "user" ||
		e.ResourceRef == nil || *e.ResourceRef != u.ID.String() || e.ActorType == nil || *e.ActorType != "system" ||
		e.Initiator["kind"] != "identity_sweep" {
		t.Errorf("event fields: category %q phase %q resource %q %v actor %v initiator %v", e.Category, e.Phase, e.ResourceType, e.ResourceRef, e.ActorType, e.Initiator)
	}
	// Every event of one transition names the run of the sweep that recorded it.
	runID, _ := e.Initiator["id"].(string)
	if _, err := uuid.Parse(runID); err != nil || !r.logs.has("identity sweep "+runID+": started") {
		t.Errorf("initiator id %q is not the run id of a logged sweep", runID)
	}
	for _, o := range []models.Organization{o2, o3, o4} {
		if id := got[o.ID.String()][0].Initiator["id"]; id != runID {
			t.Errorf("organization %s's event names run %v, want %s", o.Name, id, runID)
		}
	}
	if reason := r.refusal(t, o1Key); reason == "" {
		t.Error("the personal key is accepted after the retry committed")
	}
	if p := r.events(t, v.ID, IdentityActionDeactivated); len(p["platform"]) != 1 || len(p) != 1 {
		t.Errorf("the user without an organization has events %v, want one platform event", p)
	}

	// A later sweep with the same verdicts writes nothing more.
	r.sweepOnce(t)
	if n := len(r.events(t, u.ID, IdentityActionDeactivated)[o1.ID.String()]); n != 1 {
		t.Errorf("a repeated verdict wrote %d events in O1", n)
	}

	// Reactivation: a failed attempt writes nothing, the retry one event per organization.
	r.sweep.audit = identityAuditor(failSecond{inner: r.recorder})
	r.zit.set(u.ZitadelSubject, "USER_STATE_ACTIVE")
	r.sweepOnce(t)
	if n := len(r.events(t, u.ID, IdentityActionReactivated)); n != 0 {
		t.Fatalf("a failed reactivation left events in %d scopes", n)
	}
	r.sweep.audit = identityAuditor(r.recorder)
	r.sweepOnce(t)
	re := r.events(t, u.ID, IdentityActionReactivated)
	for _, o := range []models.Organization{o1, o2, o3, o4} {
		if n := len(re[o.ID.String()]); n != 1 {
			t.Errorf("organization %s has %d reactivation events, want 1", o.Name, n)
		}
	}
	if reason := r.refusal(t, o1Key); reason != "" {
		t.Errorf("the personal key is refused after reactivation: %s", reason)
	}
}

// TestIdentityAudit_CredentialCreatorIsChecked covers AC-22: the creator of an organization credential
// who owns no personal key is a candidate, and their deactivation writes an event listing that
// credential while it keeps authenticating.
func TestIdentityAudit_CredentialCreatorIsChecked(t *testing.T) {
	r := newAuditRig(t)
	mk := must(t)
	o := r.org(t)
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: o.ID, Name: "p"}
	r.create(t, &pool)
	w := r.user(t, "idaudit-w")
	x := r.user(t, "idaudit-x")
	r.create(t, &models.OrganizationMember{OrganizationID: o.ID, UserID: w.ID}, &models.OrganizationMember{OrganizationID: o.ID, UserID: x.ID})
	orgToken := mk(r.keys.CreateOrganizationToken(w.ID, o.ID, nil))
	jit := mk(r.keys.CreateJITToken(t.Context(), x.ID, pool.ID, o.ID, time.Hour, models.JITMintedWithAgentToken))
	r.zit.set(w.ZitadelSubject, "USER_STATE_INACTIVE")
	r.zit.set(x.ZitadelSubject, "USER_STATE_INACTIVE")
	r.sweepOnce(t)
	for _, c := range []struct {
		user  models.User
		key   *models.APIKey
		class string
	}{{w, orgToken, "organization_token"}, {x, jit, "jit_token"}} {
		got := r.events(t, c.user.ID, IdentityActionDeactivated)[o.ID.String()]
		if len(got) != 1 {
			t.Fatalf("%s: %d events, want 1", c.user.Username, len(got))
		}
		if cl := classes(t, got[0]); fmt.Sprint(cl) != "["+c.class+"]" {
			t.Errorf("%s: lists %v, want [%s]", c.user.Username, cl, c.class)
		}
		if reason := r.refusal(t, c.key); reason != "" {
			t.Errorf("%s: the %s is refused: %s", c.user.Username, c.class, reason)
		}
	}
}
