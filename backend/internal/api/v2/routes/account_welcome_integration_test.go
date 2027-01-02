// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const (
	welcomePath        = "/api/v2/account/welcome"
	welcomeResultsPath = "/api/v2/admin/welcome-results"
)

// welcomeAnswer is the account-welcomes document as a client reads it.
type welcomeAnswer struct {
	Active       bool
	Variant      string
	Step         string
	Tools        []string
	Organization string
}

// person is a signed-in account in a browser.
type person struct {
	f    *verifyFixture
	user *models.User
	http *http.Cookie
}

func (f *verifyFixture) signIn(t *testing.T, label string) *person {
	t.Helper()
	sfx := uuid.NewString()
	user := &models.User{ZitadelSubject: label + "-" + sfx, Email: label + "-" + sfx + "@test.local"}
	if err := f.db.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(f.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + sfx, Email: user.Email})
	if err != nil {
		t.Fatal(err)
	}
	return &person{f: f, user: user, http: &http.Cookie{Name: auth.SessionCookieName, Value: raw}}
}

// send is safe to call from several goroutines.
func (p *person) send(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Error(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/vnd.api+json")
	req.AddCookie(p.http)
	browserHeaders(req)
	rec := httptest.NewRecorder()
	p.f.router.ServeHTTP(rec, req)
	return rec
}

func readWelcome(t *testing.T, rec *httptest.ResponseRecorder) welcomeAnswer {
	t.Helper()
	var doc struct {
		Data struct {
			Type       string
			Attributes struct {
				Active        bool
				Variant, Step *string
				Tools         []string
			}
			Relationships struct {
				Organization struct{ Data *struct{ ID, Type string } }
			}
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK || doc.Data.Type != "account-welcomes" {
		t.Fatalf("welcome = %d %s (%v)", rec.Code, rec.Body, err)
	}
	a := doc.Data.Attributes
	answer := welcomeAnswer{Active: a.Active, Tools: a.Tools}
	if a.Variant != nil {
		answer.Variant = *a.Variant
	}
	if a.Step != nil {
		answer.Step = *a.Step
	}
	if org := doc.Data.Relationships.Organization.Data; org != nil {
		answer.Organization = org.ID
	}
	return answer
}

func (p *person) welcome(t *testing.T) welcomeAnswer {
	t.Helper()
	return readWelcome(t, p.send(t, http.MethodGet, welcomePath, nil))
}

func (p *person) start(t *testing.T) welcomeAnswer {
	t.Helper()
	return readWelcome(t, p.send(t, http.MethodPost, welcomePath, document("account-welcomes", nil)))
}

func (p *person) step(t *testing.T, org, step string) *httptest.ResponseRecorder {
	t.Helper()
	return p.send(t, http.MethodPatch, welcomePath, related(document("account-welcomes", map[string]any{"step": step}), "organization", "organizations", org))
}

func (p *person) create(t *testing.T, name string) *httptest.ResponseRecorder {
	t.Helper()
	return p.send(t, http.MethodPost, "/api/v2/organizations", document("organizations", map[string]any{"name": name}))
}

func wantStatus(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("%s = %d, want %d: %s", what, rec.Code, code, rec.Body)
	}
}

func (p *person) row(t *testing.T) models.AccountWelcome {
	t.Helper()
	var row models.AccountWelcome
	if err := p.f.db.Take(&row, "user_id = ?", p.user.ID).Error; err != nil {
		t.Fatal(err)
	}
	return row
}

// waitForBlocked returns once another connection waits for a lock that tx holds.
func waitForBlocked(t *testing.T, db, tx *gorm.DB) {
	t.Helper()
	var pid int
	if err := tx.Raw("SELECT pg_backend_pid()").Scan(&pid).Error; err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting int64
		if err := db.Raw("SELECT COUNT(*) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", pid).Scan(&waiting).Error; err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("nothing waits for the transaction")
		}
	}
}

func newOrgName(label string) string { return label + "-" + uuid.NewString()[:8] }

// TestAccountWelcome proves AC-02, AC-04 and AC-05 through the production router.
func TestAccountWelcome(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)

	t.Run("a new person is asked for a name, and a read starts nothing", func(t *testing.T) {
		p := f.signIn(t, "new")
		if got := p.welcome(t); !got.Active || got.Variant != "" || got.Step != "" || got.Tools == nil || len(got.Tools) != 0 {
			t.Errorf("before the start: %+v", got)
		}
		var rows int64
		f.db.Model(&models.AccountWelcome{}).Where("user_id = ?", p.user.ID).Count(&rows)
		if rows != 0 {
			t.Errorf("a read made %d rows", rows)
		}
		if got := p.start(t); !got.Active || !slices.Contains(models.WelcomeVariants(), got.Variant) || got.Step != "name" {
			t.Errorf("after the start: %+v", got)
		}
	})

	t.Run("simultaneous starts give one presentation", func(t *testing.T) {
		for range 20 {
			p := f.signIn(t, "pair")
			answers := make([]string, 2)
			var wg sync.WaitGroup
			for i := range answers {
				wg.Go(func() {
					var doc struct {
						Data struct{ Attributes struct{ Variant string } }
					}
					rec := p.send(t, http.MethodPost, welcomePath, document("account-welcomes", nil))
					if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
						t.Errorf("start = %d %s", rec.Code, rec.Body)
					}
					answers[i] = doc.Data.Attributes.Variant
				})
			}
			wg.Wait()
			if answers[0] != answers[1] || answers[0] != p.welcome(t).Variant {
				t.Fatalf("two starts gave %q and a later read %q", answers, p.welcome(t).Variant)
			}
		}
	})

	t.Run("a start that waits for another gets its presentation", func(t *testing.T) {
		p := f.signIn(t, "waits")
		tx := f.db.Begin()
		defer tx.Rollback()
		if _, err := repository.NewAccountWelcomeRepository(tx).Start(t.Context(), p.user.ID, models.WelcomeVariantCombined, true); err != nil {
			t.Fatal(err)
		}
		type result struct {
			state repository.AccountWelcomeState
			err   error
		}
		second := make(chan result, 1)
		go func() {
			state, err := repository.NewAccountWelcomeRepository(f.db).Start(t.Context(), p.user.ID, models.WelcomeVariantTakesShape, true)
			second <- result{state, err}
		}()
		waitForBlocked(t, f.db, tx)
		if err := tx.Commit().Error; err != nil {
			t.Fatal(err)
		}
		if got := <-second; got.err != nil || got.state.Welcome.Variant != models.WelcomeVariantCombined {
			t.Errorf("the second start got %+v, %v", got.state.Welcome, got.err)
		}
	})

	t.Run("a start during a change of memberships decides after it", func(t *testing.T) {
		p := f.signIn(t, "between")
		// What accepting an invitation holds until it commits.
		tx := f.db.Begin()
		defer tx.Rollback()
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "sso-membership:"+p.user.ID.String()).Error; err != nil {
			t.Fatal(err)
		}
		if err := tx.Create(&models.OrganizationMember{OrganizationID: f.orgB.ID, UserID: p.user.ID}).Error; err != nil {
			t.Fatal(err)
		}
		started := make(chan *httptest.ResponseRecorder, 1)
		go func() { started <- p.send(t, http.MethodPost, welcomePath, document("account-welcomes", nil)) }()
		waitForBlocked(t, f.db, tx)
		if err := tx.Commit().Error; err != nil {
			t.Fatal(err)
		}
		wantStatus(t, "start", <-started, http.StatusConflict)
		var rows int64
		if err := f.db.Model(&models.AccountWelcome{}).Where("user_id = ?", p.user.ID).Count(&rows).Error; err != nil || rows != 0 {
			t.Errorf("a person who joined has %d welcome rows, %v", rows, err)
		}
	})

	t.Run("every presentation is given", func(t *testing.T) {
		// Sixty people: the chance that one presentation of three is missing is below 1 in 10 billion.
		seen := map[string]bool{}
		for range 60 {
			seen[f.signIn(t, "spread").start(t).Variant] = true
		}
		if len(seen) != len(models.WelcomeVariants()) {
			t.Errorf("60 people got only %v", seen)
		}
	})

	t.Run("a member sees the dashboard and cannot start", func(t *testing.T) {
		member := &person{f: f, user: f.member, http: f.sessions["member"]}
		if got := member.welcome(t); got.Active {
			t.Errorf("a member gets %+v", got)
		}
		wantStatus(t, "start by a member", member.send(t, http.MethodPost, welcomePath, document("account-welcomes", nil)), http.StatusConflict)
	})

	t.Run("the organization is linked and the steps are kept until the end", func(t *testing.T) {
		p := f.signIn(t, "flow")
		p.start(t)
		wantStatus(t, "tools", p.send(t, http.MethodPatch, welcomePath, document("account-welcomes", map[string]any{"tools": []string{"ansible", "opentofu"}})), http.StatusOK)
		name := newOrgName("flow")
		wantStatus(t, "create", p.create(t, name), http.StatusCreated)
		if got := p.welcome(t); !got.Active || got.Organization != name || got.Step != "git" || !slices.Equal(got.Tools, []string{"opentofu", "ansible"}) {
			t.Fatalf("after creating: %+v", got)
		}
		for _, step := range []string{"people", "git", "people"} {
			if got := readWelcome(t, p.step(t, name, step)); got.Step != step || !got.Active {
				t.Errorf("after %s: %+v", step, got)
			}
		}
		if got := readWelcome(t, p.step(t, name, "done")); got.Active {
			t.Errorf("after the end: %+v", got)
		}
		wantStatus(t, "a late step", p.step(t, name, "people"), http.StatusConflict)
		if got := p.welcome(t); got.Active || got.Step != "done" {
			t.Errorf("a late step brought the page back: %+v", got)
		}
	})

	t.Run("another organization and a deleted one take no step", func(t *testing.T) {
		p := f.signIn(t, "other")
		p.start(t)
		wantStatus(t, "a step before an organization", p.step(t, f.orgA.Name, "git"), http.StatusConflict)
		name := newOrgName("gone")
		wantStatus(t, "create", p.create(t, name), http.StatusCreated)
		wantStatus(t, "a step for another organization", p.step(t, f.orgA.Name, "done"), http.StatusConflict)
		wantStatus(t, "delete", p.send(t, http.MethodDelete, "/api/v2/organizations/"+name, nil), http.StatusNoContent)
		if got := p.welcome(t); !got.Active || got.Organization != "" || got.Step != "name" {
			t.Errorf("after deleting the only organization: %+v", got)
		}
		wantStatus(t, "a step for the deleted organization", p.step(t, name, "done"), http.StatusConflict)

		first := p.row(t).FirstOrganizationAt
		next := newOrgName("next")
		wantStatus(t, "create again", p.create(t, next), http.StatusCreated)
		if got := p.welcome(t); got.Organization != next || got.Step != "git" {
			t.Errorf("the second organization is not the current one: %+v", got)
		}
		if again := p.row(t).FirstOrganizationAt; first == nil || !again.Equal(*first) {
			t.Errorf("the time of the first organization changed from %v to %v", first, again)
		}
	})

	t.Run("a second organization leaves the first one linked", func(t *testing.T) {
		p := f.signIn(t, "second")
		p.start(t)
		first := newOrgName("first")
		wantStatus(t, "create", p.create(t, first), http.StatusCreated)
		wantStatus(t, "create a second", p.create(t, newOrgName("second")), http.StatusCreated)
		if got := p.welcome(t); got.Organization != first || got.Step != "git" {
			t.Errorf("after a second organization: %+v", got)
		}
		wantStatus(t, "finish", p.step(t, first, "done"), http.StatusOK)
		wantStatus(t, "create a third", p.create(t, newOrgName("third")), http.StatusCreated)
		if got := p.welcome(t); got.Active || got.Organization != first {
			t.Errorf("an organization after the end brought the page back: %+v", got)
		}
	})

	t.Run("a person who is no longer an owner learns nothing", func(t *testing.T) {
		p := f.signIn(t, "demoted")
		p.start(t)
		name := newOrgName("demoted")
		wantStatus(t, "create", p.create(t, name), http.StatusCreated)
		var org models.Organization
		if err := f.db.Take(&org, "name = ?", name).Error; err != nil {
			t.Fatal(err)
		}
		if err := f.db.Exec("DELETE FROM team_members WHERE user_id = ? AND team_id IN (SELECT id FROM teams WHERE organization_id = ? AND name = 'owners')", p.user.ID, org.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got := p.welcome(t); got.Active || got.Organization != "" {
			t.Errorf("a member who was an owner gets %+v", got)
		}
		wantStatus(t, "a step by a former owner", p.step(t, name, "done"), http.StatusConflict)
		if err := f.db.Exec("DELETE FROM organization_members WHERE user_id = ? AND organization_id = ?", p.user.ID, org.ID).Error; err != nil {
			t.Fatal(err)
		}
		if got := p.welcome(t); !got.Active || got.Organization != "" {
			t.Errorf("a person who was removed gets %+v", got)
		}
	})

	t.Run("of two organizations created at once one is linked", func(t *testing.T) {
		for range 10 {
			p := f.signIn(t, "twice")
			p.start(t)
			names := []string{newOrgName("twice-a"), newOrgName("twice-b")}
			var wg sync.WaitGroup
			for _, name := range names {
				wg.Go(func() {
					if rec := p.create(t, name); rec.Code != http.StatusCreated {
						t.Errorf("create %s = %d: %s", name, rec.Code, rec.Body)
					}
				})
			}
			wg.Wait()
			if got := p.welcome(t); !slices.Contains(names, got.Organization) || got.Step != "git" {
				t.Fatalf("after two creations: %+v", got)
			}
		}
	})

	t.Run("a member added in another way is not linked", func(t *testing.T) {
		p := f.signIn(t, "added")
		p.start(t)
		if err := repository.NewOrganizationRepository(f.db).AddMember(f.orgB.ID, p.user.ID); err != nil {
			t.Fatal(err)
		}
		if got := p.welcome(t); got.Active || p.row(t).OrganizationID != nil {
			t.Errorf("a person added to an organization gets %+v", got)
		}
	})

	t.Run("a failed creation leaves nothing behind", func(t *testing.T) {
		for table, name := range map[string]string{"projects": newOrgName("fail-project"), "account_welcomes": newOrgName("fail-link")} {
			p := f.signIn(t, "fail")
			p.start(t)
			event := map[string]string{"projects": "INSERT", "account_welcomes": "UPDATE"}[table]
			fn := "refuse_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			for _, sql := range []string{
				fmt.Sprintf("CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$", fn),
				fmt.Sprintf("CREATE TRIGGER %s BEFORE %s ON %s FOR EACH ROW EXECUTE FUNCTION %s()", fn, event, table, fn),
			} {
				if err := f.af.Exec(f.name, audittest.Superuser, sql); err != nil {
					t.Fatal(err)
				}
			}
			rec := p.create(t, name)
			if err := f.af.Exec(f.name, audittest.Superuser, fmt.Sprintf("DROP FUNCTION %s() CASCADE", fn)); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("creating with %s refused = %d, want 500: %s", table, rec.Code, rec.Body)
			}
			row := p.row(t)
			var members int64
			f.db.Model(&models.OrganizationMember{}).Where("user_id = ?", p.user.ID).Count(&members)
			if got := p.welcome(t); !got.Active || got.Step != "name" || row.OrganizationID != nil || row.FirstOrganizationAt != nil || members != 0 {
				t.Errorf("after %s failed: %+v, row %+v, %d memberships", table, got, row, members)
			}
			wantStatus(t, "the same name again", p.create(t, name), http.StatusCreated)
		}
	})

	t.Run("what the API refuses", func(t *testing.T) {
		p := f.signIn(t, "wrong")
		patch := func(attributes map[string]any) *httptest.ResponseRecorder {
			return p.send(t, http.MethodPatch, welcomePath, document("account-welcomes", attributes))
		}
		wantStatus(t, "tools before the start", patch(map[string]any{"tools": []string{"ansible"}}), http.StatusConflict)
		p.start(t)
		for _, attributes := range []map[string]any{
			{},
			{"tools": []string{}},
			{"tools": []string{"pulumi"}},
			{"tools": []string{"ansible", "pulumi"}},
			{"tools": []string{"ansible"}, "step": "git"},
			{"step": "name"},
			{"step": "git"},
		} {
			wantStatus(t, fmt.Sprintf("%v", attributes), patch(attributes), http.StatusUnprocessableEntity)
		}
		unnamed := document("account-welcomes", map[string]any{"step": "git"})
		unnamed["data"].(map[string]any)["relationships"] = map[string]any{"organization": map[string]any{"data": nil}}
		wantStatus(t, "a step for a null organization", p.send(t, http.MethodPatch, welcomePath, unnamed), http.StatusUnprocessableEntity)
		for label, token := range f.tokens {
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch} {
				req := httptest.NewRequestWithContext(t.Context(), method, welcomePath, strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
					t.Errorf("%s with the %s token = %d", method, label, rec.Code)
				}
			}
		}
	})
}

// TestAccountWelcomeSettings proves AC-03 and AC-10 for the API: who may start, and a fixed presentation.
func TestAccountWelcomeSettings(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)
	early := f.signIn(t, "early")
	given := early.start(t).Variant

	for _, variant := range models.WelcomeVariants() {
		t.Setenv("STACKWEAVER_WELCOME_VARIANT", variant)
		f.router = buildHarnessRouter(t, f.db, f.authService, identityFromEnv())
		for range 5 {
			p := f.signIn(t, "fixed")
			if got := p.start(t); got.Variant != variant || p.row(t).Compared {
				t.Errorf("with %s fixed: %+v, compared %v", variant, got, p.row(t).Compared)
			}
		}
		if got := early.start(t).Variant; got != given {
			t.Errorf("the operator's %s changed a person's %s to %s", variant, given, got)
		}
		rec := early.send(t, http.MethodGet, "/api/v2/platform/settings", nil)
		if !strings.Contains(rec.Body.String(), `"welcome-variant":"`+variant+`"`) {
			t.Errorf("platform settings with %s fixed: %s", variant, rec.Body)
		}
	}

	t.Setenv("STACKWEAVER_ORGANIZATION_CREATION", "platform-admins")
	f.router = buildHarnessRouter(t, f.db, f.authService, identityFromEnv())
	p := f.signIn(t, "barred")
	if got := p.welcome(t); !got.Active {
		t.Errorf("a person who may not create gets %+v", got)
	}
	wantStatus(t, "start by a person who may not create", p.send(t, http.MethodPost, welcomePath, document("account-welcomes", nil)), http.StatusForbidden)
	wantStatus(t, "name check by a person who may not create", p.send(t, http.MethodGet, "/api/v2/account/organization-name-check?name=free", nil), http.StatusForbidden)
}

// TestWelcomeResults proves AC-09 with people made through the real routes.
func TestWelcomeResults(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	t.Setenv("STACKWEAVER_WELCOME_VARIANT", "combined")
	f := newVerifyFixture(t)
	f.signIn(t, "fixed").start(t) // not drawn, so not counted
	t.Setenv("STACKWEAVER_WELCOME_VARIANT", "rotate")
	f.router = buildHarnessRouter(t, f.db, f.authService, identityFromEnv())

	invite := func(email string) string {
		t.Helper()
		owner := &person{f: f, user: f.owner, http: f.sessions["owner"]}
		rec := owner.send(t, http.MethodPost, "/api/v2/organizations/"+f.orgA.Name+"/organization-memberships", document("organization-memberships", map[string]any{"email": email}))
		wantStatus(t, "invite", rec, http.StatusCreated)
		var doc struct{ Data struct{ ID string } }
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Data.ID
	}
	accept := func(p *person, id string) {
		t.Helper()
		wantStatus(t, "accept", p.send(t, http.MethodPost, "/api/v2/account/organization-invitations/"+id+"/actions/accept", nil), http.StatusOK)
	}
	// counted moves a person to one presentation and sets how long ago they started, in the test's own rows.
	counted := func(label string, ago time.Duration) *person {
		t.Helper()
		p := f.signIn(t, label)
		p.start(t)
		if err := f.db.Model(&models.AccountWelcome{}).Where("user_id = ?", p.user.ID).
			Updates(map[string]any{"variant": "takes-shape", "started_at": time.Now().UTC().Add(-ago)}).Error; err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Left out: an invitation that waits at the start, and one accepted after it.
	waiting := f.signIn(t, "waiting")
	invite(waiting.user.Email)
	waiting.start(t)
	joined := f.signIn(t, "joined")
	joined.start(t)
	accept(joined, invite(joined.user.Email))
	if waiting.row(t).Compared || joined.row(t).Compared {
		t.Errorf("compared: waiting %v, joined %v", waiting.row(t).Compared, joined.row(t).Compared)
	}

	// Counted: one gives up, one creates and stops, one finishes with nothing, one with both.
	counted("quits", time.Hour)
	stops := counted("stops", 10*time.Minute)
	wantStatus(t, "create", stops.create(t, newOrgName("stops")), http.StatusCreated)
	plain := counted("plain", 20*time.Minute)
	name := newOrgName("plain")
	wantStatus(t, "create", plain.create(t, name), http.StatusCreated)
	wantStatus(t, "finish", plain.step(t, name, "done"), http.StatusOK)
	full := counted("full", 60*time.Minute)
	name = newOrgName("full")
	wantStatus(t, "create", full.create(t, name), http.StatusCreated)
	var org models.Organization
	if err := f.db.Take(&org, "name = ?", name).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.VCSConnection{OrganizationID: org.ID, Provider: models.VCSProviderGit, AccountName: "git"}).Error; err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "invite", full.send(t, http.MethodPost, "/api/v2/organizations/"+name+"/organization-memberships", document("organization-memberships", map[string]any{"email": "grace@test.local"})), http.StatusCreated)
	wantStatus(t, "finish", full.step(t, name, "done"), http.StatusOK)

	admin := &person{f: f, user: f.admin, http: f.sessions["admin"]}
	read := func() (string, map[string]map[string]any) {
		t.Helper()
		rec := admin.send(t, http.MethodGet, welcomeResultsPath, nil)
		wantStatus(t, "results", rec, http.StatusOK)
		var doc struct {
			Data struct {
				Attributes struct{ Variants []map[string]any }
			}
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		results := map[string]map[string]any{}
		for _, result := range doc.Data.Attributes.Variants {
			results[result["variant"].(string)] = result
		}
		return rec.Body.String(), results
	}
	body, results := read()
	if len(results) != 3 {
		t.Fatalf("results for %d presentations: %s", len(results), body)
	}
	want := map[string]float64{"started": 4, "created-organization": 3, "finished": 2, "connected-git": 1, "invited": 1}
	got := results["takes-shape"]
	for figure, n := range want {
		if got[figure] != n {
			t.Errorf("%s = %v, want %v", figure, got[figure], n)
		}
	}
	if median, _ := got["median-seconds-to-organization"].(float64); median < 20*60 || median > 21*60 {
		t.Errorf("median = %v, want 20 minutes", got["median-seconds-to-organization"])
	}
	if len(got) != len(want)+2 {
		t.Errorf("figures = %v", got)
	}
	for _, variant := range []string{"one-at-a-time", "combined"} {
		if results[variant]["started"] != 0.0 || results[variant]["median-seconds-to-organization"] != nil {
			t.Errorf("%s = %v, want nothing counted", variant, results[variant])
		}
	}
	for _, p := range []*person{stops, plain, full, joined} {
		if strings.Contains(body, p.user.Email) || strings.Contains(body, p.user.ID.String()) {
			t.Errorf("the results name %s", p.user.Email)
		}
	}

	// A person who joined, left and then goes through the page changes no figure.
	if err := f.db.Exec("DELETE FROM organization_members WHERE user_id = ?", joined.user.ID).Error; err != nil {
		t.Fatal(err)
	}
	name = newOrgName("joined")
	wantStatus(t, "create", joined.create(t, name), http.StatusCreated)
	wantStatus(t, "finish", joined.step(t, name, "done"), http.StatusOK)
	if again, _ := read(); again != body {
		t.Errorf("results changed from %s to %s", body, again)
	}

	wantStatus(t, "results for a member", (&person{f: f, user: f.member, http: f.sessions["member"]}).send(t, http.MethodGet, welcomeResultsPath, nil), http.StatusNotFound)
	for _, label := range []string{"organization", "owner-user"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, welcomeResultsPath, nil)
		req.Header.Set("Authorization", "Bearer "+f.tokens[label])
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, req)
		wantStatus(t, "results with the "+label+" token", rec, http.StatusNotFound)
	}
}

// TestOrganizationNames proves AC-06 and the check of AC-07.
func TestOrganizationNames(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	f := newVerifyFixture(t)
	p := f.signIn(t, "names")
	base := newOrgName("base")
	wantStatus(t, "create", p.create(t, base), http.StatusCreated)
	rename := func(from string, attributes map[string]any) *httptest.ResponseRecorder {
		return p.send(t, http.MethodPatch, "/api/v2/organizations/"+from, document("organizations", attributes))
	}
	check := func(name string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v2/account/organization-name-check", nil)
		q := req.URL.Query()
		q.Set("name", name)
		return p.send(t, http.MethodGet, "/api/v2/account/organization-name-check?"+q.Encode(), nil)
	}
	available := func(name string, want bool) {
		t.Helper()
		rec := check(name)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"available":%t`, want)) {
			t.Errorf("check of %q = %d %s, want available %t", name, rec.Code, rec.Body, want)
		}
	}

	sfx := uuid.NewString()[:8]
	for _, name := range []string{"Acme" + sfx, "acme-1" + sfx, "a_b" + sfx, "7" + sfx, "-" + sfx, sfx + strings.Repeat("x", 192)} {
		available(name, true)
		wantStatus(t, "create "+name, p.create(t, name), http.StatusCreated)
		available(strings.ToUpper(name), false)
		renamed := "r-" + name[:min(len(name), 198)]
		wantStatus(t, "rename to "+renamed, rename(name, map[string]any{"name": renamed}), http.StatusOK)
		available(name, false) // held before
	}
	for _, name := range []string{
		strings.Repeat("x", 201), "Acme Cloud", "a/b", "a%b", "a?b", "a#b", "a:b", ".", "..", "-", "__", "Café", "東京", "a\n", " a",
	} {
		wantStatus(t, fmt.Sprintf("create %q", name), p.create(t, name), http.StatusUnprocessableEntity)
		wantStatus(t, fmt.Sprintf("rename to %q", name), rename(base, map[string]any{"name": name}), http.StatusUnprocessableEntity)
		wantStatus(t, fmt.Sprintf("check %q", name), check(name), http.StatusUnprocessableEntity)
	}
	wantStatus(t, "create without a name", p.create(t, ""), http.StatusUnprocessableEntity)
	wantStatus(t, "check without a name", check(""), http.StatusUnprocessableEntity)

	// An organization from before the rule keeps working under its name.
	old := "Acme Cloud " + sfx
	if err := f.db.Model(&models.Organization{}).Where("name = ?", base).Update("name", old).Error; err != nil {
		t.Fatal(err)
	}
	escaped := strings.ReplaceAll(old, " ", "%20")
	wantStatus(t, "read of an older name", p.send(t, http.MethodGet, "/api/v2/organizations/"+escaped, nil), http.StatusOK)
	rec := rename(escaped, map[string]any{"name": old, "email": "new@test.local"})
	wantStatus(t, "update of an older name", rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), "new@test.local") {
		t.Errorf("the email was not saved: %s", rec.Body)
	}
}

var accountWelcomeWrites = []writeCase{
	{route: "GET " + welcomePath, prepare: accountWelcomeFixture(http.MethodGet, welcomePath, func(string) any { return nil })},
	{route: "POST " + welcomePath, prepare: accountWelcomeFixture(http.MethodPost, welcomePath, func(string) any { return document("account-welcomes", nil) })},
	{route: "PATCH " + welcomePath, prepare: accountWelcomeFixture(http.MethodPatch, welcomePath, func(org string) any {
		return related(document("account-welcomes", map[string]any{"step": "people"}), "organization", "organizations", org)
	})},
	{route: "GET /api/v2/account/organization-name-check", prepare: accountWelcomeFixture(http.MethodGet, "/api/v2/account/organization-name-check?name=golden-free-name", func(string) any { return nil })},
}

func init() {
	registerWriteCases(accountWelcomeWrites...)
}

// accountWelcomeFixture signs in a person who created the harness organization on the welcome page and
// has reached its Git step.
func accountWelcomeFixture(method, path string, body func(org string) any) func(*testing.T, *writeRun) *http.Request {
	return func(t *testing.T, w *writeRun) *http.Request {
		t.Helper()
		sfx := strings.ToLower(method) + "-" + uuid.NewString()
		user := models.User{ZitadelSubject: "golden-welcome-" + sfx, Email: "golden-welcome-" + sfx + "@example.test"}
		var owners models.Team
		org, err := repository.NewOrganizationRepository(w.db).GetByName(w.org())
		if err != nil {
			t.Fatal(err)
		}
		if err := w.db.Take(&owners, "organization_id = ? AND name = ?", org.ID, models.TeamNameOwners).Error; err != nil {
			t.Fatal(err)
		}
		create := func(row any) {
			t.Helper()
			if err := w.db.Create(row).Error; err != nil {
				t.Fatalf("creating %T: %v", row, err)
			}
		}
		create(&user)
		create(&models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID})
		create(&models.TeamMember{TeamID: owners.ID, UserID: user.ID})
		create(&models.AccountWelcome{
			UserID: user.ID, Variant: models.WelcomeVariantCombined, StartedAt: time.Now().UTC(), Tools: "opentofu,ansible",
			OrganizationID: &org.ID, Step: models.WelcomeStepGit,
		})
		raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(w.db), auth.DefaultSessionLimits, time.Now).
			Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "welcome-" + user.ID.String(), Email: user.Email})
		if err != nil {
			t.Fatal(err)
		}
		var payload bytes.Buffer
		if document := body(w.org()); document != nil {
			if err := json.NewEncoder(&payload).Encode(document); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, &payload)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
		return browserHeaders(req)
	}
}

func TestGoldenAccountWelcomeWrites(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	h := setupGoldenHarness(t)
	for _, wc := range accountWelcomeWrites {
		t.Run(wc.route, func(t *testing.T) {
			recordDatabaseWriteFixture(t, h, wc, nil)
		})
	}
}
