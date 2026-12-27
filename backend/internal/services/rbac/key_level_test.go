// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
)

// Every scope form a stored key can have: what the key screens and the token endpoints create, what
// CreateAPIKey accepts beyond them (any permission name, several scopes at once), and what it once
// accepted or only a row written by hand holds. A form that is none of the recognised ones carries no
// level, and a key without a level administers nothing.
func TestKeyLevel(t *testing.T) {
	org, otherOrg := uuid.New(), uuid.New()
	team, otherTeam := uuid.New(), uuid.New()
	project := uuid.New()
	orgScope := func(level string) string { return "org:" + org.String() + ":" + level }
	teamScope := func(level string) string { return "team:" + team.String() + ":" + level }
	projectScope := func(level string) string { return "project:" + project.String() + ":" + level }
	elsewhere := func(level string) string { return "org:" + otherOrg.String() + ":" + level }
	key := func(scopes ...string) *models.APIKey {
		return &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindOrg, OrganizationID: &org, Scopes: scopes}
	}
	ofKind := func(kind string, scopes ...string) *models.APIKey {
		k := key(scopes...)
		k.Kind = kind
		return k
	}
	personal := func(scopes ...string) *models.APIKey {
		return &models.APIKey{ID: uuid.New(), Kind: models.APIKeyKindUser, Scopes: scopes}
	}
	teamToken := func(scopes ...string) *models.APIKey {
		k := key(scopes...)
		k.IsTeamToken, k.TeamID = true, &team
		return k
	}
	orgToken := key(orgScope("admin"))
	orgToken.IsOrgToken = true
	auditToken := key(orgScope("read"))
	auditToken.IsAuditToken = true
	agentToken := key(orgScope("runner:register"))
	agentToken.IsAgentToken = true
	unbound := key()
	unbound.OrganizationID = nil
	unboundWildcard := key("*")
	unboundWildcard.OrganizationID = nil

	const none, unrestricted = "", LevelUnrestricted
	for name, tc := range map[string]struct {
		key  *models.APIKey
		want string
	}{
		"no key": {nil, none},

		// Explicitly unrestricted.
		"a personal token":                         {personal(), unrestricted},
		"a platform administrator's token":         {personal("platform:admin"), unrestricted},
		"no scopes":                                {key(), unrestricted},
		"the wildcard":                             {key("*"), unrestricted},
		"the wildcard beside a level":              {key(orgScope("read"), "*"), unrestricted},
		"the wildcard before an unknown form":      {key("*", orgScope("maintain")), unrestricted},
		"a personal token with a scope of its own": {personal(orgScope("write")), none},
		"a personal token with an unknown scope":   {personal("maintain"), none},
		"a personal token that does not parse":     {personal("org:not-an-id:admin"), none},

		// The organization's scopes.
		"organization read":                 {key(orgScope("read")), "read"},
		"organization write":                {key(orgScope("write")), "write"},
		"organization admin":                {key(orgScope("admin")), "admin"},
		"surrounding space":                 {key(" " + orgScope("admin") + "\t"), "admin"},
		"the highest organization scope":    {key(orgScope("read"), orgScope("write")), "write"},
		"the highest, named first":          {key(orgScope("admin"), orgScope("read")), "admin"},
		"the organization token":            {orgToken, "admin"},
		"the audit trail token":             {auditToken, "read"},
		"write with Launcher registration":  {key(orgScope("runner:register"), orgScope("write")), "write"},
		"only Launcher registration":        {key(orgScope("runner:register")), none},
		"an agent token":                    {agentToken, none},
		"an unknown permission":             {key(orgScope("maintain")), none},
		"another case":                      {key(orgScope("Admin")), none},
		"an empty permission":               {key(orgScope("")), none},
		"a permission that ends in a level": {key(orgScope("runner:admin")), none},
		"an organization permission of *":   {key(orgScope("*")), none},
		"an unknown permission and write":   {key(orgScope("maintain"), orgScope("write")), "write"},

		// Another organization's scopes say nothing here, and leave the key judged as its owner.
		"write beside another organization's admin":   {key(elsewhere("admin"), orgScope("write")), "write"},
		"only another organization's admin":           {key(elsewhere("admin")), none},
		"another organization's admin and team admin": {key(elsewhere("admin"), teamScope("admin")), none},
		"another organization's and project write":    {key(elsewhere("write"), projectScope("write")), none},

		// A team's scopes, which count only when no organization scope does.
		"team read":                              {key(teamScope("read")), "read"},
		"team write":                             {key(teamScope("write")), "write"},
		"team admin":                             {key(teamScope("admin")), "admin"},
		"the highest team scope":                 {key(teamScope("write"), teamScope("admin")), "admin"},
		"an unknown team permission":             {key(teamScope("maintain")), none},
		"a team permission of *":                 {key(teamScope("*")), none},
		"organization write and team admin":      {key(orgScope("write"), teamScope("admin")), "write"},
		"team admin and organization write":      {key(teamScope("admin"), orgScope("write")), "write"},
		"Launcher registration and team admin":   {key(orgScope("runner:register"), teamScope("admin")), none},
		"team write and project admin":           {key(teamScope("write"), projectScope("admin")), "write"},
		"project admin and team write":           {key(projectScope("admin"), teamScope("write")), "write"},
		"unknown team permission, project write": {key(teamScope("maintain"), projectScope("write")), none},
		"project admin, unknown team permission": {key(projectScope("admin"), teamScope("maintain")), none},
		"admin of a team it is not judged as":    {key("team:"+otherTeam.String()+":admin", teamScope("write")), "write"},
		"admin of another team, then unknown":    {key("team:"+otherTeam.String()+":admin", teamScope("maintain")), none},

		// The team token is judged as its team, whatever its scopes name.
		"a team token":                                  {teamToken(teamScope("admin")), "admin"},
		"a team token at write":                         {teamToken(teamScope("write")), "write"},
		"a team token with another team's scope":        {teamToken("team:" + otherTeam.String() + ":admin"), none},
		"a team token with an earlier scope of its own": {teamToken(teamScope("admin"), "team:"+otherTeam.String()+":read"), "admin"},
		"a team token with project admin":               {teamToken(projectScope("admin")), none},
		"a team token without scopes":                   {teamToken(), unrestricted},

		// A project key's level counts in its project only; Subject keeps it from everything else.
		"a project key":                           {key(projectScope("write")), "write"},
		"a project admin key":                     {key(projectScope("admin")), "admin"},
		"an unknown project permission":           {key(projectScope("maintain")), none},
		"project write and Launcher registration": {key(projectScope("write"), orgScope("runner:register")), none},

		// Scopes that name no resource of an organization.
		"a user scope":                      {key("user:admin"), none},
		"a bare permission":                 {key("admin"), none},
		"an empty scope":                    {key(""), none},
		"organization write and a bare one": {key(orgScope("write"), "admin"), "write"},
		"team write and a bare one":         {key("admin", teamScope("write")), "write"},
		"only a platform scope":             {key("platform:admin"), none},
		"write and a platform scope":        {key(orgScope("write"), "platform:admin"), "write"},
		"a launcher token":                  {key("runner:"+uuid.NewString()+":heartbeat", "runner:"+uuid.NewString()+":jobs"), none},
		"scopes that do not parse":          {key("org:not-an-id:admin"), none},
		"one scope that does not parse":     {key(orgScope("admin"), "workspace:"+project.String()+":admin"), none},
		"a scope without a permission":      {key("org:" + org.String()), none},

		// Keys that are not an organization's.
		"no organization":                   {unbound, none},
		"no organization, wildcard":         {unboundWildcard, none},
		"a hosted key":                      {ofKind(models.APIKeyKindHosted, "hosted:register"), none},
		"a job token":                       {ofKind(models.APIKeyKindJob, "job:run:run-1:*"), none},
		"a job token without scopes":        {ofKind(models.APIKeyKindJob), none},
		"a state recovery token":            {ofKind(models.APIKeyKindStateRecovery, orgScope("admin")), none},
		"a kind this version does not know": {ofKind("later", orgScope("admin")), none},
		"a key without a kind":              {ofKind("", orgScope("admin")), none},
	} {
		t.Run(name, func(t *testing.T) {
			got := KeyLevel(tc.key)
			if got != tc.want {
				t.Errorf("KeyLevel = %q, want %q", got, tc.want)
			}
			// What the level is for: only Admin and an unrestricted key administer.
			ctx := WithRequestKey(t.Context(), RequestKey{ID: uuid.New(), Level: got, Changes: true})
			if may, want := heldToKeyLevel(ctx, "check", true), tc.want == "admin" || tc.want == unrestricted; may != want {
				t.Errorf("may administer = %v, want %v", may, want)
			}
		})
	}
}

// A change refused for the key's level is logged with the key, the route and the check; one refused
// because the key's owner lacks the permission is not.
func TestOrganizationKeyLevel_RefusalIsLogged(t *testing.T) {
	const check = "CheckOrgManageTeams"
	id := uuid.New()
	key := func(level string, changes bool) *RequestKey {
		return &RequestKey{ID: id, Level: level, Route: "POST /api/v2/organizations/:name/teams", Changes: changes}
	}
	for name, tc := range map[string]struct {
		key    *RequestKey
		may    bool
		want   bool
		logged bool
	}{
		"a write key makes a change its owner may make":     {key: key("write", true), may: true, logged: true},
		"a read key makes a change its owner may make":      {key: key("read", true), may: true, logged: true},
		"a write key makes a change its owner may not make": {key: key("write", true)},
		"an admin key makes a change its owner may make":    {key: key("admin", true), may: true, want: true},
		"an admin key makes a change its owner may not":     {key: key("admin", true)},
		"an unrestricted key makes a change":                {key: key(LevelUnrestricted, true), may: true, want: true},
		"a key without a level makes a change":              {key: key("", true), may: true, logged: true},
		"a key without a level reads":                       {key: key("", false), may: true, want: true},
		"a write key reads":                                 {key: key("write", false), may: true, want: true},
		"a request without a key makes a change":            {may: true, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			logger.InitWithOptions(logger.Options{Level: "info", Output: &out})
			defer logger.Init("")
			ctx := t.Context()
			if tc.key != nil {
				ctx = WithRequestKey(ctx, *tc.key)
			}
			if got := heldToKeyLevel(ctx, check, tc.may); got != tc.want {
				t.Errorf("heldToKeyLevel = %v, want %v", got, tc.want)
			}
			if !tc.logged {
				if out.Len() > 0 {
					t.Errorf("logged %s, want nothing", out.String())
				}
				return
			}
			var line map[string]any
			if err := json.Unmarshal(out.Bytes(), &line); err != nil {
				t.Fatalf("want one log line, got %q: %v", out.String(), err)
			}
			for field, want := range map[string]string{"level": "WARN", "key_level": tc.key.Level, "key_id": id.String(), "route": tc.key.Route, "check": check} {
				if line[field] != want {
					t.Errorf("%s = %v, want %s", field, line[field], want)
				}
			}
		})
	}
}
