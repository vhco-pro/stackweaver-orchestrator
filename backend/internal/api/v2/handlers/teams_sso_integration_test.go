// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A team's SSO provider through the team routes: the attribute on every team representation, how a
// request sets, keeps and clears it and the group ID, the owners team that takes neither, and
// partial updates that do not undo each other.
//
// Skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// ssoTeams is the system teams fixture with the team read routes and row-scoped cleanup of the
// provider mappings.
func ssoTeams(t *testing.T) *systemTeamsFixture {
	t.Helper()
	f := setupSystemTeams(t)
	t.Cleanup(func() {
		f.db.Where("team_id IN (?)", f.db.Model(&models.Team{}).Select("id").Where("organization_id = ?", f.org.ID)).Delete(&models.TeamSSOProvider{})
	})
	teamH := NewTeamHandlerV2(repository.NewTeamRepository(f.db), f.orgRepo, auth.NewService(repository.NewUserRepository(f.db)), f.rbac)
	f.router.GET("/api/v2/organizations/:name/teams/:teamName", teamH.Get)
	return f
}

// send returns the status and the data.attributes of the response.
func (f *systemTeamsFixture) send(t *testing.T, as, method, path string, attrs map[string]any) (int, map[string]any) {
	t.Helper()
	body := ""
	if attrs != nil {
		body = storedAsSentDocument(t, "teams", attrs)
	}
	code, raw := storedAsSentCall(t, f.router, method, path, f.users[as].ID, body)
	var doc struct {
		Data struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	_ = json.Unmarshal([]byte(raw), &doc)
	if doc.Data.Attributes != nil {
		doc.Data.Attributes["__id"] = doc.Data.ID
	}
	return code, doc.Data.Attributes
}

func (f *systemTeamsFixture) byID(team string) string {
	return "/api/v2/teams/" + f.teams[team].ID.String()
}

func (f *systemTeamsFixture) byName(team string) string {
	return "/api/v2/organizations/" + f.org.Name + "/teams/" + team
}

// stored returns the team's group ID column and its provider mapping, nil for none.
func (f *systemTeamsFixture) stored(t *testing.T, id uuid.UUID) (group, provider *string, name string) {
	t.Helper()
	var team models.Team
	if err := f.db.Take(&team, "id = ?", id).Error; err != nil {
		t.Fatalf("read team: %v", err)
	}
	var rows []models.TeamSSOProvider
	if err := f.db.Find(&rows, "team_id = ?", id).Error; err != nil {
		t.Fatalf("read the provider mapping: %v", err)
	}
	if len(rows) == 1 {
		provider = &rows[0].ProviderID
	}
	return team.SSOTeamID, provider, team.Name
}

func wantAttr(t *testing.T, what string, attrs map[string]any, key string, want any) {
	t.Helper()
	got, present := attrs[key]
	if !present {
		t.Errorf("%s: the response has no %s key", what, key)
		return
	}
	if got != want {
		t.Errorf("%s: %s = %v, want %v", what, key, got, want)
	}
}

func strOrNil(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

// AC-06: the attribute round-trips through create and both PATCH routes; leaving it out keeps it and
// null or "" clears it; a group ID is accepted without it; every team representation carries the
// key, null when unset.
func TestTeamSSOProvider_RoundTrip(t *testing.T) {
	f := ssoTeams(t)
	teamsPath := "/api/v2/organizations/" + f.org.Name + "/teams"

	code, created := f.send(t, "owner", http.MethodPost, teamsPath, map[string]any{"name": "mapped", "sso-team-id": "grp-" + f.org.Name, "sso-provider-id": "idp-a"})
	if code != http.StatusCreated {
		t.Fatalf("create with both attributes = %d", code)
	}
	wantAttr(t, "create", created, "sso-provider-id", "idp-a")
	wantAttr(t, "create", created, "sso-team-id", "grp-"+f.org.Name)
	id := uuid.MustParse(created["__id"].(string))
	f.teams["mapped"] = &models.Team{ID: id}

	code, alone := f.send(t, "owner", http.MethodPost, teamsPath, map[string]any{"name": "group-only", "sso-team-id": "only-" + f.org.Name})
	if code != http.StatusCreated {
		t.Fatalf("create with a group ID alone = %d", code)
	}
	wantAttr(t, "create with a group ID alone", alone, "sso-provider-id", nil)

	for _, read := range []string{f.byID("mapped"), f.byName("mapped")} {
		code, got := f.send(t, "owner", http.MethodGet, read, nil)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d", read, code)
		}
		wantAttr(t, "GET "+read, got, "sso-provider-id", "idp-a")
	}
	code, owners := f.send(t, "owner", http.MethodGet, f.byID("owners"), nil)
	if code != http.StatusOK {
		t.Fatalf("GET the owners team = %d", code)
	}
	wantAttr(t, "the owners team", owners, "sso-provider-id", nil)

	_, raw := storedAsSentCall(t, f.router, http.MethodGet, teamsPath+"?page[size]=100", f.users["owner"].ID, "")
	var list struct {
		Data []struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list.Data) < 6 {
		t.Fatalf("list = %d teams (%v), want the six of the organization", len(list.Data), err)
	}
	for _, team := range list.Data {
		want := any(nil)
		if team.ID == id.String() {
			want = "idp-a"
		}
		wantAttr(t, "list entry "+team.Attributes["name"].(string), team.Attributes, "sso-provider-id", want)
	}

	// Both PATCH routes: omission keeps, a value replaces, null and "" clear.
	for _, path := range []string{f.byID("mapped"), f.byName("mapped")} {
		for _, step := range []struct {
			what  string
			attrs map[string]any
			want  any
		}{
			{"an update without the attribute", map[string]any{"description": "kept"}, "idp-a"},
			{"a new value", map[string]any{"sso-provider-id": "idp-b"}, "idp-b"},
			{"null", map[string]any{"sso-provider-id": nil}, nil},
			{"a value again", map[string]any{"sso-provider-id": "idp-a"}, "idp-a"},
			{"an empty string", map[string]any{"sso-provider-id": ""}, nil},
			{"the first value", map[string]any{"sso-provider-id": "idp-a"}, "idp-a"},
		} {
			code, got := f.send(t, "owner", http.MethodPatch, path, step.attrs)
			if code != http.StatusOK {
				t.Fatalf("PATCH %s with %s = %d", path, step.what, code)
			}
			wantAttr(t, "PATCH "+path+" with "+step.what, got, "sso-provider-id", step.want)
			if _, provider, _ := f.stored(t, id); strOrNil(provider) != step.want {
				t.Errorf("PATCH %s with %s stored provider %v, want %v", path, step.what, strOrNil(provider), step.want)
			}
			if group, _, _ := f.stored(t, id); strOrNil(group) != "grp-"+f.org.Name {
				t.Errorf("PATCH %s with %s changed the group ID to %v", path, step.what, strOrNil(group))
			}
		}
	}
}

// AC-11: "" clears the group ID and stores NULL, so two cleared teams do not collide, and null
// clears it just like an empty string.
func TestTeamSSOProvider_ClearingTheGroupID(t *testing.T) {
	f := ssoTeams(t)
	for _, tc := range []struct {
		team, path string
		clear      any
	}{
		{"managers", f.byID("managers"), nil},
		{"devs", f.byName("devs"), ""},
	} {
		group := tc.team + "-" + f.org.Name
		if code, _ := f.send(t, "owner", http.MethodPatch, tc.path, map[string]any{"sso-team-id": group}); code != http.StatusOK {
			t.Fatalf("set the group ID of %s = %d", tc.team, code)
		}
		code, got := f.send(t, "owner", http.MethodPatch, tc.path, map[string]any{"description": "x"})
		if code != http.StatusOK {
			t.Fatalf("PATCH %s without a group ID = %d", tc.path, code)
		}
		wantAttr(t, "an omitted group ID", got, "sso-team-id", group)

		code, got = f.send(t, "owner", http.MethodPatch, tc.path, map[string]any{"sso-team-id": tc.clear})
		if code != http.StatusOK {
			t.Fatalf("PATCH %s clearing the group ID = %d", tc.path, code)
		}
		wantAttr(t, "a cleared group ID", got, "sso-team-id", nil)
		if group, _, _ := f.stored(t, f.teams[tc.team].ID); group != nil {
			t.Errorf("team %s stores group ID %q after clearing, want NULL", tc.team, *group)
		}
	}
}

// AC-11: the team named owners takes no group ID and no provider: 422 after the permission check and
// before every other check, judged by the name the request leaves the team with. Clearing is allowed.
func TestTeamSSOProvider_OwnersTeamTakesNoMapping(t *testing.T) {
	f := ssoTeams(t)
	teamsPath := "/api/v2/organizations/" + f.org.Name + "/teams"
	mapping := []map[string]any{
		{"sso-team-id": "owners-" + f.org.Name},
		{"sso-provider-id": "idp-a"},
	}

	for _, attrs := range mapping {
		for _, path := range []string{f.byID("owners"), f.byName("owners")} {
			code, raw := storedAsSentCall(t, f.router, http.MethodPatch, path, f.users["owner"].ID, storedAsSentDocument(t, "teams", attrs))
			if code != http.StatusUnprocessableEntity {
				t.Errorf("PATCH %s with %v as an owner = %d, want 422", path, attrs, code)
			}
			var doc struct {
				Errors []struct{ Status, Title, Detail string } `json:"errors"`
			}
			if err := json.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Errors) != 1 || doc.Errors[0].Status != "422" || doc.Errors[0].Detail == "" {
				t.Errorf("PATCH %s with %v answered %s, want one JSON:API error with status 422 and a detail", path, attrs, raw)
			}
			// Who may update the team is decided first: a caller who may not manage teams, and one
			// who may but is no owner, are refused before the rule is looked at.
			for _, as := range []string{"dev", "manager"} {
				if code, _ := f.send(t, as, http.MethodPatch, path, attrs); code != http.StatusForbidden {
					t.Errorf("PATCH %s with %v as the %s = %d, want 403", path, attrs, as, code)
				}
			}
		}

		// A rename to owners with a mapping is judged by the new name, before the rename itself is refused.
		renamed := map[string]any{"name": "owners"}
		for k, v := range attrs {
			renamed[k] = v
		}
		for _, path := range []string{f.byID("devs"), f.byName("devs")} {
			if code, _ := f.send(t, "owner", http.MethodPatch, path, renamed); code != http.StatusUnprocessableEntity {
				t.Errorf("PATCH %s renaming to owners with %v = %d, want 422", path, attrs, code)
			}
		}

		// Create: 422 before the answer a create named owners gets without a mapping.
		create := map[string]any{"name": "owners"}
		for k, v := range attrs {
			create[k] = v
		}
		if code, _ := f.send(t, "owner", http.MethodPost, teamsPath, create); code != http.StatusUnprocessableEntity {
			t.Errorf("create named owners with %v = %d, want 422", attrs, code)
		}
		if code, _ := f.send(t, "dev", http.MethodPost, teamsPath, create); code != http.StatusForbidden {
			t.Errorf("create named owners with %v without manage teams = %d, want 403", attrs, code)
		}
	}
	if code, _ := f.send(t, "owner", http.MethodPost, teamsPath, map[string]any{"name": "owners"}); code != http.StatusForbidden {
		t.Errorf("create named owners without a mapping = %d, want the 403 it gets today", code)
	}
	for _, team := range []string{"owners", "devs"} {
		if group, provider, name := f.stored(t, f.teams[team].ID); group != nil || provider != nil || name != team {
			t.Errorf("team %s is now %q with group %v and provider %v, want it unchanged", team, name, strOrNil(group), strOrNil(provider))
		}
	}

	// A mapped team cannot take the owners name, so its mapping never moves onto an owners team.
	if code, _ := f.send(t, "owner", http.MethodPatch, f.byID("devs"), map[string]any{"sso-team-id": "devs-" + f.org.Name, "sso-provider-id": "idp-a"}); code != http.StatusOK {
		t.Fatalf("map the devs team = %d", code)
	}
	if code, _ := f.send(t, "owner", http.MethodPatch, f.byID("devs"), map[string]any{"name": "owners"}); code != http.StatusForbidden {
		t.Errorf("rename a mapped team to owners without a mapping attribute = %d, want the 403 a rename gets today", code)
	}
	if group, provider, name := f.stored(t, f.teams["devs"].ID); name != "devs" || strOrNil(group) != "devs-"+f.org.Name || strOrNil(provider) != "idp-a" {
		t.Errorf("the mapped team is now %q with group %v and provider %v, want devs with its mapping", name, strOrNil(group), strOrNil(provider))
	}

	// Clearing is allowed on the owners team, also a mapping stored before this rule existed.
	if err := f.db.Model(&models.Team{}).Where("id = ?", f.teams["owners"].ID).Update("sso_team_id", "legacy-"+f.org.Name).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Create(&models.TeamSSOProvider{TeamID: f.teams["owners"].ID, ProviderID: "idp-legacy"}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _ := f.send(t, "owner", http.MethodPatch, f.byID("owners"), map[string]any{"description": "edited"}); code != http.StatusOK {
		t.Errorf("an update of a mapped owners team that sets no mapping = %d, want 200", code)
	}
	if group, provider, _ := f.stored(t, f.teams["owners"].ID); strOrNil(group) != "legacy-"+f.org.Name || strOrNil(provider) != "idp-legacy" {
		t.Errorf("an update that sets no mapping changed the stored one to %v and %v", strOrNil(group), strOrNil(provider))
	}
	if code, _ := f.send(t, "owner", http.MethodPatch, f.byName("owners"), map[string]any{"sso-team-id": "", "sso-provider-id": ""}); code != http.StatusOK {
		t.Errorf("clearing the mapping of the owners team = %d, want 200", code)
	}
	if group, provider, _ := f.stored(t, f.teams["owners"].ID); group != nil || provider != nil {
		t.Errorf("the owners team keeps group %v and provider %v after clearing", strOrNil(group), strOrNil(provider))
	}
}

// waitForWaiters returns once n backends wait behind the lock that holderPID holds.
func waitForWaiters(t *testing.T, f *systemTeamsFixture, holderPID, n int) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var waiting int
		// The second request queues behind the first one's claim on the row, so it is counted
		// through the request it waits for.
		if err := f.db.Raw(`SELECT count(*) FROM pg_stat_activity a WHERE a.wait_event_type = 'Lock' AND (
				@holder = ANY(pg_blocking_pids(a.pid))
				OR EXISTS (SELECT 1 FROM unnest(pg_blocking_pids(a.pid)) AS b(pid) WHERE @holder = ANY(pg_blocking_pids(b.pid))))`,
			sql.Named("holder", holderPID)).Scan(&waiting).Error; err != nil {
			t.Fatalf("reading the lock waits: %v", err)
		}
		if waiting >= n {
			return
		}
	}
	t.Fatalf("fewer than %d requests waited on the held team row", n)
}

// AC-13: an update keeps every attribute it leaves out at its committed value, also when another
// update of the same team commits between its read and its write: neither of two partial updates
// undoes the other, and an update addressed by a name that is changed meanwhile lands on that team
// without bringing the old name back.
func TestTeamSSOProvider_PartialUpdatesDoNotUndoEachOther(t *testing.T) {
	for _, route := range []string{"by id", "by name"} {
		t.Run(route, func(t *testing.T) {
			f := ssoTeams(t)
			path := f.byID("devs")
			if route == "by name" {
				path = f.byName("devs")
			}

			// Two updates start while the row is locked, one of the description and one of the
			// provider; each has resolved the team by then.
			tx := f.db.Begin()
			if tx.Error != nil {
				t.Fatal(tx.Error)
			}
			defer tx.Rollback()
			if err := tx.Exec(`UPDATE teams SET visibility = 'secret' WHERE id = ?`, f.teams["devs"].ID).Error; err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			codes := make([]int, 2)
			for i, attrs := range []map[string]any{{"description": "second writer"}, {"sso-provider-id": "idp-a", "sso-team-id": "race-" + f.org.Name}} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					codes[i], _ = f.send(t, "owner", http.MethodPatch, path, attrs)
				}()
			}
			waitForWaiters(t, f, dbtest.BackendPID(t, tx), 2)
			// The holder renames the team and makes it visible: an update that saved the row it
			// read before the lock would undo both.
			if err := tx.Exec(`UPDATE teams SET name = 'renamed', visibility = 'organization' WHERE id = ?`, f.teams["devs"].ID).Error; err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit().Error; err != nil {
				t.Fatal(err)
			}
			wg.Wait()

			if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
				t.Fatalf("the two updates answered %v, want 200 and 200", codes)
			}
			var team models.Team
			if err := f.db.Take(&team, "id = ?", f.teams["devs"].ID).Error; err != nil {
				t.Fatal(err)
			}
			group, provider, _ := f.stored(t, team.ID)
			if team.Name != "renamed" || team.Visibility != "organization" {
				t.Errorf("the team is %q with visibility %q, want the committed rename and visibility kept", team.Name, team.Visibility)
			}
			if team.Description != "second writer" || strOrNil(provider) != "idp-a" || strOrNil(group) != "race-"+f.org.Name {
				t.Errorf("description %q, provider %v, group %v: one update undid the other", team.Description, strOrNil(provider), strOrNil(group))
			}
		})
	}
}

// A team update holds one pooled connection for its locked transaction, so everything it asks while
// it holds it runs on that transaction or was asked before (#1212). On a pool of one connection an
// update that borrowed a second one would wait for ever; the watchdog fails the test instead.
func TestTeamUpdate_HoldsOneConnection(t *testing.T) {
	f := ssoTeams(t)
	pool := poolUnderTest(t, 1)
	orgRepo, teamRepo := repository.NewOrganizationRepository(pool), repository.NewTeamRepository(pool)
	teamH := NewTeamHandlerV2(teamRepo, orgRepo, auth.NewService(repository.NewUserRepository(pool)),
		rbac.NewServiceWithTeams(orgRepo, teamRepo, repository.NewProjectRepository(pool)))
	router := storedAsSentRouter()
	router.PATCH("/api/v2/organizations/:name/teams/:teamName", teamH.Update)
	router.PATCH("/api/v2/teams/:id", teamH.UpdateByID)

	for _, tc := range []struct {
		what  string
		path  func() string
		attrs map[string]any
	}{
		// Each of these made the update ask the pool for a second connection inside the lock.
		{"a rename, by id", func() string { return f.byID("devs") }, map[string]any{"name": "devs-renamed"}},
		{"a rename, by name", func() string { return f.byName("devs-renamed") }, map[string]any{"name": "devs"}},
		{"new organization access, by id", func() string { return f.byID("devs") }, map[string]any{"organization-access": map[string]any{"manage-run-tasks": true}}},
		{"new organization access, by name", func() string { return f.byName("devs") }, map[string]any{"organization-access": map[string]any{"manage-run-tasks": false}}},
		{"a visibility change, by id", func() string { return f.byID("devs") }, map[string]any{"visibility": "secret"}},
		{"a visibility change, by name", func() string { return f.byName("devs") }, map[string]any{"visibility": "organization"}},
		{"the owners team, by id", func() string { return f.byID("owners") }, map[string]any{"description": "edited"}},
		{"the owners team, by name", func() string { return f.byName("owners") }, map[string]any{"description": "edited again"}},
	} {
		withinPool(t, pool, 15*time.Second, func() {
			code, raw := storedAsSentCall(t, router, http.MethodPatch, tc.path(), f.users["owner"].ID, storedAsSentDocument(t, "teams", tc.attrs))
			if code != http.StatusOK {
				t.Errorf("%s = %d, want 200 (%s)", tc.what, code, raw)
			}
		})
	}
}

// AC-13: a whole-form save that sends back the mapping it read does not restore one that another
// write removed while the save waited for the team.
func TestTeamSSOProvider_EchoedMappingKeepsAConcurrentRemoval(t *testing.T) {
	f := ssoTeams(t)
	group := "grp-" + f.org.Name
	code, created := f.send(t, "owner", http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/teams",
		map[string]any{"name": "mapped", "sso-team-id": group, "sso-provider-id": "idp-a"})
	if code != http.StatusCreated {
		t.Fatalf("creating the mapped team = %d", code)
	}
	id := uuid.MustParse(created["__id"].(string))

	for _, path := range []string{"/api/v2/teams/" + id.String(), f.byName("mapped")} {
		mapping := map[string]any{"sso-team-id": group, "sso-provider-id": "idp-a"}
		if code, _ := f.send(t, "owner", http.MethodPatch, path, mapping); code != http.StatusOK {
			t.Fatalf("restoring the mapping = %d", code)
		}
		holder := dbtest.HoldTransaction(t, f.db, func(tx *gorm.DB) error {
			if err := tx.Exec(`UPDATE teams SET sso_team_id = NULL WHERE id = ?`, id).Error; err != nil {
				return err
			}
			return tx.Exec(`DELETE FROM team_sso_providers WHERE team_id = ?`, id).Error
		})
		var got map[string]any
		holder.CommitBehind(t, f.db, func() {
			code, got = f.send(t, "owner", http.MethodPatch, path,
				map[string]any{"description": "edited", "sso-team-id": group, "sso-provider-id": "idp-a"})
		})
		if code != http.StatusOK {
			t.Fatalf("PATCH %s = %d", path, code)
		}
		wantAttr(t, "PATCH "+path, got, "sso-team-id", nil)
		wantAttr(t, "PATCH "+path, got, "sso-provider-id", nil)
		if stored, provider, _ := f.stored(t, id); stored != nil || provider != nil {
			t.Errorf("PATCH %s restored the mapping: group %v, provider %v", path, strOrNil(stored), strOrNil(provider))
		}
	}
}

func TestTeamSSOProvider_ListReadsOneMapping(t *testing.T) {
	f := ssoTeams(t)
	path := "/api/v2/organizations/" + f.org.Name + "/teams"
	code, created := f.send(t, "owner", http.MethodPost, path, map[string]any{
		"name": "mapped", "sso-team-id": "old-group", "sso-provider-id": "old-provider",
	})
	if code != http.StatusCreated {
		t.Fatalf("creating mapped team: HTTP %d", code)
	}
	id := uuid.MustParse(created["__id"].(string))
	changed := false
	if err := f.db.Callback().Query().After("gorm:query").Register("test:change_sso_mapping", func(db *gorm.DB) {
		if changed || db.Statement.Table != "teams" || !strings.Contains(db.Statement.SQL.String(), "ORDER BY name ASC") {
			return
		}
		changed = true
		err := repository.NewTeamRepository(f.db).EditLocked(id, func(_ *gorm.DB, team *models.Team, provider *string) error {
			group := "new-group"
			team.SSOTeamID = &group
			*provider = "new-provider"
			return nil
		})
		if err != nil {
			t.Fatalf("changing the mapping after the list query: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	code, raw := storedAsSentCall(t, f.router, http.MethodGet, path, f.users["owner"].ID, "")
	if !changed || code != http.StatusOK {
		t.Fatalf("listing while the mapping changed: changed = %t, HTTP %d: %s", changed, code, raw)
	}
	var doc struct {
		Data []struct {
			ID         string
			Attributes map[string]any
		}
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	for _, team := range doc.Data {
		if team.ID == id.String() {
			wantAttr(t, "list snapshot", team.Attributes, "sso-team-id", "old-group")
			wantAttr(t, "list snapshot", team.Attributes, "sso-provider-id", "old-provider")
			return
		}
	}
	t.Fatal("mapped team missing from list")
}

// A group ID longer than the column is refused by name on create and edit, counted in characters.
func TestTeamSSOGroup_TooLong(t *testing.T) {
	f := ssoTeams(t)
	teamsPath := "/api/v2/organizations/" + f.org.Name + "/teams"
	longest := "é" + strings.Repeat("a", 254-len(f.org.Name)) + f.org.Name
	code, created := f.send(t, "owner", http.MethodPost, teamsPath, map[string]any{"name": "long-group", "sso-team-id": longest})
	if code != http.StatusCreated {
		t.Fatalf("create with 255 characters = %d, want 201", code)
	}
	f.teams["long-group"] = &models.Team{ID: uuid.MustParse(created["__id"].(string))}
	if code, _ := f.send(t, "owner", http.MethodPost, teamsPath, map[string]any{"name": "too-long", "sso-team-id": longest + "a"}); code != http.StatusUnprocessableEntity {
		t.Errorf("create with 256 characters = %d, want 422", code)
	}
	if code, _ := f.send(t, "owner", http.MethodPatch, f.byID("long-group"), map[string]any{"sso-team-id": longest + "a"}); code != http.StatusUnprocessableEntity {
		t.Errorf("edit to 256 characters = %d, want 422", code)
	}
}
