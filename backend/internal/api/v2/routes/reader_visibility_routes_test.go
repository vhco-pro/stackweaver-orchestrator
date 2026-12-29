// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// What a member with read access is answered, through the router the server mounts: a job
// template's callback key and a notification channel's address and header values belong to those
// who may change them, and an organization that disables user tokens is closed to them on the
// routes that resolve their organization in the handler.
//
// The harness database is a throwaway, dropped when the test ends.

//go:build integration

package routes_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// memberToken adds a member whose team holds access and returns the member's own user token.
func (f *scopedTokensFixture) memberToken(t *testing.T, access models.TeamOrganizationAccess) string {
	t.Helper()
	s := uuid.NewString()[:8]
	user := models.User{ID: uuid.New(), ZitadelSubject: "reader-" + s, Email: "reader-" + s + "@test.local"}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reader-" + s}
	access.ID, access.TeamID = uuid.New(), team.ID
	for _, row := range []any{
		&user, &team, &access,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	_, token, err := f.keys.CreateUserToken(user.ID, "reader-"+s, nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	return token
}

func (f *scopedTokensFixture) body(t *testing.T, token, path string) string {
	t.Helper()
	rec := f.do(t, token, http.MethodGet, path, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d.\nbody: %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

type visibilityCaller struct {
	name     string
	token    string
	canWrite bool
}

func (f *scopedTokensFixture) visibilityCallers(t *testing.T) []visibilityCaller {
	t.Helper()
	scope := "org:" + f.org.ID.String() + ":"
	return []visibilityCaller{
		{"reader", f.memberToken(t, models.TeamOrganizationAccess{ReadAnsible: true}), false},
		{"manager", f.memberToken(t, models.TeamOrganizationAccess{ManageAnsible: true}), true},
		{"read-key", f.scopedKey(t, scope+"read"), false},
		{"write-key", f.scopedKey(t, scope+"write"), true},
		{"admin-key", f.scopedKey(t, scope+"admin"), true},
	}
}

func visibilityAttributes(t *testing.T, body string, id uuid.UUID) map[string]any {
	t.Helper()
	var document struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &document); err != nil {
		t.Fatal(err)
	}
	type resource struct {
		ID         uuid.UUID      `json:"id"`
		Attributes map[string]any `json:"attributes"`
	}
	var resources []resource
	if len(document.Data) > 0 && document.Data[0] == '[' {
		if err := json.Unmarshal(document.Data, &resources); err != nil {
			t.Fatal(err)
		}
	} else {
		var item resource
		if err := json.Unmarshal(document.Data, &item); err != nil {
			t.Fatal(err)
		}
		resources = []resource{item}
	}
	for _, item := range resources {
		if item.ID == id {
			return item.Attributes
		}
	}
	t.Fatalf("response has no resource %s", id)
	return nil
}

func TestReaderVisibility_CallbackKey(t *testing.T) {
	f := setupScopedTokens(t)
	const key = "0123456789abcdef0123456789abcdef"
	s := uuid.NewString()[:8]
	playbook := models.AnsiblePlaybook{ID: uuid.New(), ProjectID: f.project.ID, Name: "reader-" + s, PlaybookPath: "site.yml"}
	inventory := models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "reader-" + s, Type: "static"}
	keyed := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "reader-" + s, AllowCallbacks: true, HostConfigKey: key}
	unkeyed := models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: f.project.ID, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "no-key-" + s}
	for _, row := range []any{&playbook, &inventory, &keyed, &unkeyed} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	for _, caller := range f.visibilityCallers(t) {
		t.Run(caller.name, func(t *testing.T) {
			for _, template := range []models.AnsibleJobTemplate{keyed, unkeyed} {
				wantKey := ""
				if caller.canWrite {
					wantKey = template.HostConfigKey
				}
				for _, path := range []string{
					"/api/v2/ansible/job-templates/" + template.ID.String(),
					"/api/v2/organizations/" + f.org.Name + "/ansible/job-templates?page[size]=100",
					"/api/v2/projects/" + f.project.ID.String() + "/ansible/job-templates",
				} {
					body := f.body(t, caller.token, path)
					attrs := visibilityAttributes(t, body, template.ID)
					if got, want := attrs["has-host-config-key"], template.HostConfigKey != ""; got != want {
						t.Errorf("GET %s template %s has-host-config-key = %v, want %t", path, template.Name, got, want)
					}
					if attrs["host-config-key"] != wantKey || (!caller.canWrite && strings.Contains(body, key)) {
						t.Errorf("GET %s template %s discloses the wrong callback key", path, template.Name)
					}
				}
			}
		})
	}
}

func TestReaderVisibility_NotificationConfig(t *testing.T) {
	f := setupScopedTokens(t)
	full := map[string]any{
		"url": "https://hooks.example.test/services/path-token?sig=query-token", "method": "POST", "username": "robot",
		"headers": map[string]any{"Authorization": "Bearer header-token"},
	}
	reduced := map[string]any{
		"url": "https://hooks.example.test", "method": "POST", "username": "robot",
		"headers": map[string]any{"Authorization": ""},
	}
	safe := map[string]any{"url": "https://hooks.example.test", "method": "POST"}
	channels := []struct {
		name          string
		full, reduced map[string]any
		id            uuid.UUID
	}{
		{"reduced", full, reduced, uuid.New()},
		{"complete", safe, safe, uuid.New()},
		{"empty", map[string]any{}, map[string]any{}, uuid.New()},
	}
	for _, tc := range channels {
		config, err := json.Marshal(tc.full)
		if err != nil {
			t.Fatal(err)
		}
		channel := models.AnsibleNotificationTemplate{ID: tc.id, OrganizationID: f.org.ID, Name: tc.name + "-" + uuid.NewString()[:8], Type: models.NotificationTypeWebhook, Config: datatypes.JSON(config)}
		if err := f.h.db.Create(&channel).Error; err != nil {
			t.Fatalf("seeding channel: %v", err)
		}
	}
	path := "/api/v2/organizations/" + f.org.Name + "/ansible/notification-templates"
	for _, caller := range f.visibilityCallers(t) {
		t.Run(caller.name, func(t *testing.T) {
			body := f.body(t, caller.token, path)
			for _, tc := range channels {
				attrs := visibilityAttributes(t, body, tc.id)
				wantConfig, wantWithheld := tc.full, false
				if !caller.canWrite {
					wantConfig, wantWithheld = tc.reduced, tc.name == "reduced"
				}
				if got := attrs["config-withheld"]; got != wantWithheld {
					t.Errorf("%s channel config-withheld = %v, want %t", tc.name, got, wantWithheld)
				}
				if got := attrs["config"]; !reflect.DeepEqual(got, wantConfig) {
					t.Errorf("%s channel config = %v, want %v", tc.name, got, wantConfig)
				}
			}
			for _, value := range []string{"header-token", "path-token", "query-token"} {
				if !caller.canWrite && strings.Contains(body, value) {
					t.Errorf("response discloses %s", value)
				}
			}
		})
	}
}

// Another organization's resource and one that does not exist get the same answer from the router the
// server mounts, whichever kind of token asks. A member without access is still told so.
func TestForeignResourcesAnswerAsAbsent(t *testing.T) {
	f := setupScopedTokens(t)
	stranger := models.User{ID: uuid.New(), ZitadelSubject: "stranger-" + uuid.NewString(), Email: uuid.NewString()[:8] + "@test.local"}
	if err := f.h.db.Create(&stranger).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, userToken, err := f.keys.CreateUserToken(stranger.ID, "stranger", nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "foreign-" + uuid.NewString()[:8]}
	if err := f.h.db.Create(&pool).Error; err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	absentOrg := "absent-" + uuid.NewString()[:8]
	pairs := []struct{ method, existing, absent string }{
		{http.MethodGet, "/api/v2/workspaces/" + f.wsInP.ID, "/api/v2/workspaces/ws-0000000000000000"},
		{http.MethodPatch, "/api/v2/workspaces/" + f.wsInP.ID, "/api/v2/workspaces/ws-0000000000000000"},
		{http.MethodGet, "/api/v2/organizations/" + f.org.Name + "/workspaces/" + f.wsInP.Name, "/api/v2/organizations/" + absentOrg + "/workspaces/" + f.wsInP.Name},
		{http.MethodGet, "/api/v2/organizations/" + f.org.Name, "/api/v2/organizations/" + absentOrg},
		{http.MethodGet, "/api/v2/organizations/" + f.org.Name + "/entitlement-set", "/api/v2/organizations/" + absentOrg + "/entitlement-set"},
		{http.MethodGet, "/api/v2/organizations/" + f.org.Name + "/workspaces", "/api/v2/organizations/" + absentOrg + "/workspaces"},
		{http.MethodGet, "/api/v2/projects/" + f.project.ID.String(), "/api/v2/projects/" + uuid.NewString()},
		{http.MethodGet, "/api/v2/agent-pools/" + pool.ID.String() + "/queue-depth", "/api/v2/agent-pools/" + uuid.NewString() + "/queue-depth"},
	}
	for who, token := range map[string]string{"a user token": userToken, "an organization token": otherOrgToken(t, f)} {
		for _, p := range pairs {
			got, want := f.do(t, token, p.method, p.existing, nil), f.do(t, token, p.method, p.absent, nil)
			if got.Code != http.StatusNotFound || got.Code != want.Code || got.Body.String() != want.Body.String() {
				t.Errorf("%s, %s %s: %d %s, absent %d %s; want the same 404", who, p.method, p.existing, got.Code, got.Body.String(), want.Code, want.Body.String())
			}
		}
	}
	member := f.memberToken(t, models.TeamOrganizationAccess{})
	if rec := f.do(t, member, http.MethodGet, "/api/v2/workspaces/"+f.wsInP.ID, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a member without access: %d, want 403", rec.Code)
	}
}

func TestUserTokensDisabled_HandlerResolvedRoutes(t *testing.T) {
	f := setupScopedTokens(t)
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reader-" + uuid.NewString()[:8], OrganizationScoped: true}
	if err := f.h.db.Create(&pool).Error; err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	member := f.memberToken(t, models.TeamOrganizationAccess{ManageAgentPools: true, ReadWorkspaces: true, ReadProjects: true, ReadAnsible: true})
	_, owner, err := f.keys.CreateUserToken(f.owner.ID, "reader-owner-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint the owner's user token: %v", err)
	}
	poolPath := "/api/v2/agent-pools/" + pool.ID.String()
	check := func(t *testing.T, who, token string, reached bool) {
		t.Helper()
		if got := strings.Contains(f.body(t, token, "/api/v2/dashboard/stats"), f.org.Name); got != reached {
			t.Errorf("%s: the dashboard shows the organization = %t, want %t", who, got, reached)
		}
		depth, mint := http.StatusOK, http.StatusCreated
		if !reached {
			depth, mint = http.StatusForbidden, http.StatusForbidden
		}
		if rec := f.do(t, token, http.MethodGet, poolPath+"/queue-depth", nil); rec.Code != depth {
			t.Errorf("%s: queue-depth = %d, want %d.\nbody: %s", who, rec.Code, depth, rec.Body.String())
		}
		if rec := f.do(t, token, http.MethodPost, poolPath+"/jit-token", map[string]any{"data": map[string]any{"attributes": map[string]any{}}}); rec.Code != mint {
			t.Errorf("%s: jit-token = %d, want %d.\nbody: %s", who, rec.Code, mint, rec.Body.String())
		}
	}
	check(t, "a member while user tokens are allowed", member, true)
	if err := f.h.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update("user_tokens_enabled", false).Error; err != nil {
		t.Fatalf("disable user tokens: %v", err)
	}
	check(t, "a member while user tokens are disabled", member, false)
	check(t, "an owner while user tokens are disabled", owner, true)
}

// The registry protocol authenticates its Bearer tokens itself. An organization's own tokens and its
// members' read a private module and provider, everyone else is answered as if there were none, and a
// member whose token the organization's policy refuses is told so.
func TestRegistryProtocol_TokensOfTheRouter(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	module := models.Module{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reader-" + s, Provider: "aws"}
	provider := models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: "reader-" + s, RegistryName: "private", Namespace: f.org.Name}
	for _, row := range []any{
		&module, &models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", PublishedAt: time.Now()},
		&provider, &models.ProviderVersion{ProviderID: provider.ID, Version: "1.0.0", Protocols: "5.0"},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	stranger := models.User{ID: uuid.New(), ZitadelSubject: "stranger-" + s, Email: "stranger-" + s + "@test.local"}
	if err := f.h.db.Create(&stranger).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	_, strangerToken, err := f.keys.CreateUserToken(stranger.ID, "stranger-"+s, nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	_, ownerToken, err := f.keys.CreateUserToken(f.owner.ID, "owner-"+s, nil)
	if err != nil {
		t.Fatalf("mint the owner's user token: %v", err)
	}
	member := f.memberToken(t, models.TeamOrganizationAccess{})
	orgToken := f.scopedKey(t, "org:"+f.org.ID.String()+":read")
	foreign := otherOrgToken(t, f)

	paths := []string{
		"/v1/modules/" + f.org.Name + "/" + module.Name + "/aws/versions",
		"/v1/providers/" + f.org.Name + "/" + provider.Name + "/versions",
	}
	check := func(t *testing.T, who, token string, want int) {
		t.Helper()
		for _, path := range paths {
			if rec := f.do(t, token, http.MethodGet, path, nil); rec.Code != want {
				t.Errorf("%s: GET %s = %d, want %d.\nbody: %s", who, path, rec.Code, want, rec.Body.String())
			}
		}
	}
	check(t, "a member's user token", member, http.StatusOK)
	check(t, "a read token of the organization", orgToken, http.StatusOK)
	check(t, "a user token from outside", strangerToken, http.StatusNotFound)
	check(t, "a token of another organization", foreign, http.StatusNotFound)
	check(t, "a token that does not verify", "tfe-not-a-token", http.StatusUnauthorized)

	if err := f.h.db.Model(&models.Organization{}).Where("id = ?", f.org.ID).Update("user_tokens_enabled", false).Error; err != nil {
		t.Fatalf("disable user tokens: %v", err)
	}
	check(t, "a member's user token while user tokens are disabled", member, http.StatusForbidden)
	check(t, "an owner's user token while user tokens are disabled", ownerToken, http.StatusOK)
	check(t, "a read token of the organization while user tokens are disabled", orgToken, http.StatusOK)
	check(t, "a user token from outside while user tokens are disabled", strangerToken, http.StatusNotFound)

	// The member is told why, and someone outside reads what they read for an artifact that does not exist.
	for _, path := range paths {
		if body := f.do(t, member, http.MethodGet, path, nil).Body.String(); !strings.Contains(body, "user tokens") {
			t.Errorf("a member's refusal on %s does not give the reason: %s", path, body)
		}
		absent := strings.Replace(strings.Replace(path, module.Name, "absent-"+s, 1), provider.Name, "absent-"+s, 1)
		got, want := f.do(t, strangerToken, http.MethodGet, path, nil).Body.String(), f.do(t, strangerToken, http.MethodGet, absent, nil).Body.String()
		if got != want {
			t.Errorf("GET %s from outside = %s, want the answer for an absent artifact, %s", path, got, want)
		}
	}
}

// A launcher token carries the user who registered the launcher for attribution only. On the registry
// and signing key routes, which authenticate their own tokens, it reads the answer for something that
// does not exist, in the user's other organizations and in its own. A token of another organization
// reads the same.
func TestRegistryRoutes_LauncherTokenAnswersAsAbsent(t *testing.T) {
	f := setupScopedTokens(t)
	s := uuid.NewString()[:8]
	home := models.Organization{ID: uuid.New(), Name: "launcher-home-" + s}
	pool := models.AgentPool{ID: uuid.New(), OrganizationID: home.ID, Name: "launcher-" + s}
	module := models.Module{ID: uuid.New(), OrganizationID: f.org.ID, Name: "launcher-" + s, Provider: "aws"}
	provider := models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: "launcher-" + s, RegistryName: "private", Namespace: f.org.Name}
	for _, row := range []any{
		&home, &pool,
		&module, &models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", PublishedAt: time.Now()},
		&provider, &models.ProviderVersion{ProviderID: provider.ID, Version: "1.0.0", Protocols: "5.0"},
	} {
		if err := f.h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	tokens := map[string]string{"a token of another organization": otherOrgToken(t, f)}
	for who, org := range map[string]uuid.UUID{"a launcher token of another organization": home.ID, "a launcher token of the organization": f.org.ID} {
		_, token, err := f.keys.CreateRunnerToken(f.owner.ID, uuid.New(), org, pool.ID, "launcher-"+s)
		if err != nil {
			t.Fatalf("mint a launcher token: %v", err)
		}
		tokens[who] = token
	}
	armor := func(namespace string) map[string]any {
		return map[string]any{"data": map[string]any{"type": "gpg-keys", "attributes": map[string]any{"namespace": namespace, "ascii-armor": "x"}}}
	}
	const gpg = "/api/registry/private/v2/gpg-keys"
	pairs := []struct {
		method, existing, absent string
		existingBody, absentBody any
	}{
		{method: http.MethodGet, existing: "/v1/modules/" + f.org.Name + "/" + module.Name + "/aws/versions", absent: "/v1/modules/" + f.org.Name + "/absent-" + s + "/aws/versions"},
		{method: http.MethodGet, existing: "/v1/providers/" + f.org.Name + "/" + provider.Name + "/versions", absent: "/v1/providers/" + f.org.Name + "/absent-" + s + "/versions"},
		{method: http.MethodGet, existing: gpg + "/" + f.org.Name + "/ABCDEF", absent: gpg + "/absent-" + s + "/ABCDEF"},
		{method: http.MethodPost, existing: gpg, absent: gpg, existingBody: armor(f.org.Name), absentBody: armor("absent-" + s)},
	}
	for who, token := range tokens {
		for _, p := range pairs {
			got, want := f.do(t, token, p.method, p.existing, p.existingBody), f.do(t, token, p.method, p.absent, p.absentBody)
			if got.Code != http.StatusNotFound || want.Code != got.Code || got.Body.String() != want.Body.String() {
				t.Errorf("%s, %s %s: %d %s, absent %d %s; want the same 404", who, p.method, p.existing, got.Code, got.Body.String(), want.Code, want.Body.String())
			}
		}
	}
}

// A registry list that cannot tell which organizations the caller belongs to fails the same way
// whether or not the namespace it names exists.
func TestRegistryLists_FailedMembershipLookupIsTheSameForAnyNamespace(t *testing.T) {
	f := setupScopedTokens(t)
	_, user, err := f.keys.CreateUserToken(f.owner.ID, "lists-"+uuid.NewString()[:8], nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	tokens := map[string]string{"a user token": user, "a token of another organization": otherOrgToken(t, f)}
	const callback = "test:fail-membership"
	if err := f.h.db.Callback().Query().Before("gorm:query").Register(callback, func(tx *gorm.DB) {
		if _, member := tx.Statement.Model.(*models.OrganizationMember); member {
			_ = tx.AddError(errors.New("membership lookup failed"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.h.db.Callback().Query().Remove(callback) })
	absent := "absent-" + uuid.NewString()[:8]
	for who, token := range tokens {
		for _, path := range []string{"/v1/modules/%s", "/v1/modules/search?q=x&namespace=%s", "/v1/providers/%s", "/v1/providers/search?q=x&namespace=%s"} {
			got, want := f.do(t, token, http.MethodGet, fmt.Sprintf(path, f.org.Name), nil), f.do(t, token, http.MethodGet, fmt.Sprintf(path, absent), nil)
			if got.Code != http.StatusInternalServerError || want.Code != got.Code || got.Body.String() != want.Body.String() {
				t.Errorf("%s, GET "+path+": %d %s, absent %d %s; want the same 500", who, f.org.Name, got.Code, got.Body.String(), want.Code, want.Body.String())
			}
		}
	}
}

// Notification configurations, run triggers and tags are workspace settings: like the workspace's own
// settings they need admin access, and write access is refused.
func TestWorkspaceSettingsRoutes_NeedAdmin(t *testing.T) {
	f := setupScopedTokens(t)
	source := models.Workspace{ProjectID: f.project.ID, Name: "source-" + uuid.NewString()[:8]}
	if err := f.h.db.Create(&source).Error; err != nil {
		t.Fatalf("seed workspace: %v", err)
	}
	withAccess := func(level string) string {
		t.Helper()
		token := f.memberToken(t, models.TeamOrganizationAccess{})
		var team models.Team
		if err := f.h.db.Where("organization_id = ? AND name LIKE 'reader-%'", f.org.ID).Order("created_at DESC").First(&team).Error; err != nil {
			t.Fatalf("load team: %v", err)
		}
		for _, ws := range []string{f.wsInP.ID, source.ID} {
			if err := f.h.db.Create(&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: ws, Access: &level}).Error; err != nil {
				t.Fatalf("grant %s: %v", level, err)
			}
		}
		return token
	}
	writer, admin := withAccess("write"), withAccess("admin")

	base := "/api/v2/workspaces/" + f.wsInP.ID
	object := func(typ string, members map[string]any) map[string]any {
		members["type"] = typ
		return map[string]any{"data": members}
	}
	// A disabled configuration sends nothing.
	notification := object("notification-configurations", map[string]any{"attributes": map[string]any{
		"name": "settings", "destination-type": "generic", "url": "https://hooks.example.test/x", "enabled": false,
	}})
	trigger := object("run-triggers", map[string]any{"relationships": map[string]any{"sourceable": map[string]any{"data": map[string]any{"type": "workspaces", "id": source.ID}}}})
	tags := map[string]any{"data": []any{map[string]any{"type": "tag-bindings", "attributes": map[string]any{"key": "env", "value": "test"}}}}

	do := func(method, path string, body any) string {
		t.Helper()
		if rec := f.do(t, writer, method, path, body); rec.Code != http.StatusForbidden {
			t.Errorf("write access: %s %s = %d, want 403.\nbody: %s", method, path, rec.Code, rec.Body.String())
		}
		rec := f.do(t, admin, method, path, body)
		if rec.Code >= 300 {
			t.Fatalf("admin access: %s %s = %d.\nbody: %s", method, path, rec.Code, rec.Body.String())
		}
		var created struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		return created.Data.ID
	}
	id := do(http.MethodPost, base+"/notification-configurations", notification)
	do(http.MethodPatch, "/api/v2/notification-configurations/"+id, object("notification-configurations", map[string]any{"attributes": map[string]any{"name": "renamed"}}))
	for _, path := range []string{base + "/notification-configurations", base + "/run-triggers?filter[run-trigger][type]=inbound", base + "/tag-bindings"} {
		f.body(t, writer, path)
	}
	do(http.MethodDelete, "/api/v2/notification-configurations/"+id, nil)
	id = do(http.MethodPost, base+"/run-triggers", trigger)
	do(http.MethodDelete, "/api/v2/run-triggers/"+id, nil)
	do(http.MethodPatch, base+"/tag-bindings", tags)
}
