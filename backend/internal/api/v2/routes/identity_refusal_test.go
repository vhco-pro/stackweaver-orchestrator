// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A deactivated user's personal tokens, through the router the server mounts (#1128, D1, D4; AC-01
// to AC-04). The identity sweep's verdict is written straight into user_identities here, as the sweep
// would record it; the sweep itself is proven in the auth package. Every credential is first shown
// to work, then refused with its existing response while its owner is deactivated, and restored when
// the owner is reactivated, as far as it would have worked without the suspension. Organization
// credentials of the same owner keep working throughout.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const revokedDetail = "invalid or revoked API token"

type identityFixture struct {
	*scopedTokensFixture
	member   models.User
	owners   uuid.UUID
	run      models.Run
	pool     models.AgentPool
	module   models.Module
	provider models.Provider
}

// setupIdentity adds a member of the organization's owners team, whose tokens the tests suspend, a
// planned run in wsInP, a customer agent pool and a private module and provider.
func setupIdentity(t *testing.T) *identityFixture {
	t.Helper()
	f := &identityFixture{scopedTokensFixture: setupScopedTokens(t)}
	db := f.h.db
	var owners models.Team
	if err := db.Where("organization_id = ? AND name = 'owners'", f.org.ID).First(&owners).Error; err != nil {
		t.Fatalf("find the owners team: %v", err)
	}
	f.owners = owners.ID
	s := uuid.NewString()[:8]
	f.member = models.User{ID: uuid.New(), Email: "leaver-" + s + "@example.test", Username: "leaver-" + s, ZitadelSubject: "leaver-" + s}
	f.run = models.Run{ID: "run-idr" + s + "0000", WorkspaceID: f.wsInP.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply}
	f.pool = models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: "identity-" + s}
	f.module = models.Module{ID: uuid.New(), OrganizationID: f.org.ID, Name: "identity-mod-" + s, Provider: "aws"}
	f.provider = models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: "identity" + s, Namespace: f.org.Name, RegistryName: "private"}
	for _, row := range []any{
		&f.member, &models.OrganizationMember{OrganizationID: f.org.ID, UserID: f.member.ID},
		&models.TeamMember{TeamID: f.owners, UserID: f.member.ID}, &f.run, &f.pool,
		&f.module, &models.ModuleVersion{ModuleID: f.module.ID, Version: "1.0.0", PublishedAt: time.Now()}, &f.provider,
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return f
}

// setState records the identity verdict the sweep would record for user.
func (f *identityFixture) setState(t *testing.T, user uuid.UUID, state, zitadelState string) {
	t.Helper()
	now := time.Now()
	row := models.UserIdentity{UserID: user, State: state, ZitadelState: &zitadelState, VerifiedAt: &now, ChangedAt: &now}
	if err := f.h.db.Save(&row).Error; err != nil {
		t.Fatalf("record identity %s: %v", state, err)
	}
}

func (f *identityFixture) suspend(t *testing.T, zitadelState string) {
	f.setState(t, f.member.ID, models.IdentityStateDeactivated, zitadelState)
}

func (f *identityFixture) restore(t *testing.T) {
	f.setState(t, f.member.ID, models.IdentityStateActive, "USER_STATE_ACTIVE")
}

// unanswered records that Zitadel has given no answer about the active member for d.
func (f *identityFixture) unanswered(t *testing.T, d time.Duration) {
	t.Helper()
	since := time.Now().Add(-d)
	row := models.UserIdentity{UserID: f.member.ID, State: models.IdentityStateActive, UnansweredSince: &since}
	if err := f.h.db.Save(&row).Error; err != nil {
		t.Fatalf("record unanswered reads: %v", err)
	}
}

func (f *identityFixture) userToken(t *testing.T) (string, uuid.UUID) {
	t.Helper()
	k, token, err := f.keys.CreateUserToken(f.member.ID, "leaver-"+uuid.NewString()[:6], nil)
	if err != nil {
		t.Fatalf("mint a user token: %v", err)
	}
	return token, k.ID
}

func (f *identityFixture) scopedKeyOf(t *testing.T, user uuid.UUID, scopes ...string) (string, uuid.UUID) {
	t.Helper()
	k, token, err := f.keys.CreateAPIKey(user, "leaver-"+uuid.NewString()[:6], scopes, nil)
	if err != nil {
		t.Fatalf("mint a key with %v: %v", scopes, err)
	}
	return token, k.ID
}

// orgKey is a Settings key with write access and the agent pool permission (runner:register), which
// the queue-depth and just-in-time routes require of a scoped key.
func (f *identityFixture) orgKey(t *testing.T) (string, uuid.UUID) {
	return f.scopedKeyOf(t, f.member.ID, "org:"+f.org.ID.String()+":write", "org:"+f.org.ID.String()+":runner:register")
}

func (f *identityFixture) registrationKey(t *testing.T) (string, uuid.UUID) {
	return f.scopedKeyOf(t, f.member.ID, "org:"+f.org.ID.String()+":runner:register")
}

func (f *identityFixture) lastUsed(t *testing.T, id uuid.UUID) *time.Time {
	t.Helper()
	var k models.APIKey
	if err := f.h.db.First(&k, "id = ?", id).Error; err != nil {
		t.Fatalf("read key: %v", err)
	}
	return k.LastUsedAt
}

func (f *identityFixture) expiresAt(t *testing.T, id uuid.UUID) *time.Time {
	t.Helper()
	var k models.APIKey
	if err := f.h.db.First(&k, "id = ?", id).Error; err != nil {
		t.Fatalf("read key: %v", err)
	}
	return k.ExpiresAt
}

// refusedAsRevoked asserts a revoked-token 401 with its existing detail.
func refusedAsRevoked(t *testing.T, what string, code int, body, detail string) {
	t.Helper()
	if code != http.StatusUnauthorized {
		t.Errorf("%s = %d, want 401.\nbody: %s", what, code, body)
		return
	}
	if detail != "" && !strings.Contains(body, detail) {
		t.Errorf("%s answered 401 without %q.\nbody: %s", what, detail, body)
	}
}

func (f *identityFixture) get(t *testing.T, token, path string) (int, string) {
	t.Helper()
	rec := f.do(t, token, http.MethodGet, path, nil)
	return rec.Code, rec.Body.String()
}

// jitToken mints a just-in-time token for the pool through the real route with token.
func (f *identityFixture) jitToken(t *testing.T, token string, want int) (string, uuid.UUID) {
	t.Helper()
	rec := f.do(t, token, http.MethodPost, "/api/v2/agent-pools/"+f.pool.ID.String()+"/jit-token",
		map[string]any{"data": map[string]any{"type": "agent-jit-tokens", "attributes": map[string]any{"expires-in": 3600}}})
	if rec.Code != want {
		t.Fatalf("POST jit-token = %d, want %d.\nbody: %s", rec.Code, want, rec.Body.String())
	}
	if want != http.StatusCreated {
		return "", uuid.Nil
	}
	var doc struct {
		Data struct {
			ID         string `json:"id"`
			Attributes struct {
				Token string `json:"token"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("jit-token body: %v", err)
	}
	return doc.Data.Attributes.Token, uuid.MustParse(doc.Data.ID)
}

// register registers a launcher in the pool with token through the real route.
func (f *identityFixture) register(t *testing.T, token string) (int, string, string) {
	t.Helper()
	rec := f.do(t, token, http.MethodPost, "/api/v2/runner/register",
		map[string]any{
			"agent_pool_id": f.pool.ID.String(), "name": "identity-" + uuid.NewString()[:8], "tofu_version": "1.9.0",
			"capabilities": []string{runnercontract.CapabilityJobToken},
		})
	var resp struct {
		RunnerID     string `json:"runner_id"`
		RunnerAPIKey string `json:"runner_api_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	return rec.Code, resp.RunnerID, resp.RunnerAPIKey + "|" + rec.Body.String()
}

func (f *identityFixture) heartbeat(t *testing.T, launcherToken, runnerID string) int {
	t.Helper()
	return f.do(t, launcherToken, http.MethodPost, "/api/v2/runner/heartbeat",
		map[string]any{"runner_id": runnerID, "status": "online"}).Code
}

func (f *identityFixture) queueDepth(t *testing.T, token string) int {
	t.Helper()
	return f.do(t, token, http.MethodGet, "/api/v2/agent-pools/"+f.pool.ID.String()+"/queue-depth", nil).Code
}

// logPaths are the path and query forms of a log-read URL fetched with token.
func (f *identityFixture) logPaths(t *testing.T, token string) (string, string) {
	t.Helper()
	path := logReadURLPath(t, f.scopedTokensFixture, token, f.run.ID)
	u, err := url.Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	segments := strings.Split(u.Path, "/")
	logToken := segments[len(segments)-1]
	query := strings.TrimSuffix(u.Path, "/"+logToken) + "?token=" + url.QueryEscape(logToken)
	return path, query
}

func (f *identityFixture) privateRegistry(t *testing.T, token string) map[string]int {
	t.Helper()
	paths := map[string]string{
		"module read":     fmt.Sprintf("/v1/modules/%s/%s/%s", f.org.Name, f.module.Name, f.module.Provider),
		"module download": fmt.Sprintf("/v1/modules/%s/%s/%s/1.0.0/download", f.org.Name, f.module.Name, f.module.Provider),
		"provider read":   fmt.Sprintf("/v1/providers/%s/%s", f.provider.Namespace, f.provider.Name),
	}
	out := map[string]int{}
	for name, p := range paths {
		out[name], _ = f.get(t, token, p)
	}
	return out
}

// listsPrivate reports whether the registry's module search and list show the private module to
// token.
func (f *identityFixture) listsPrivate(t *testing.T, token string) (bool, bool) {
	t.Helper()
	code, search := f.get(t, token, "/v1/modules/search?q="+url.QueryEscape(f.module.Name))
	if code != http.StatusOK {
		t.Fatalf("module search = %d.\nbody: %s", code, search)
	}
	code, list := f.get(t, token, "/v1/modules/"+f.org.Name)
	if code != http.StatusOK {
		t.Fatalf("module list = %d.\nbody: %s", code, list)
	}
	return strings.Contains(search, f.module.Name), strings.Contains(list, f.module.Name)
}

// TestIdentityRefusal_PersonalTokens: AC-01 to AC-03 through every entry point, for each Zitadel
// state that deactivates.
func TestIdentityRefusal_PersonalTokens(t *testing.T) {
	for _, zstate := range []string{"USER_STATE_INACTIVE", "USER_STATE_LOCKED", "USER_STATE_DELETED", models.ZitadelStateNotFound} {
		t.Run(zstate, func(t *testing.T) {
			f := setupIdentity(t)
			userToken, userID := f.userToken(t)
			orgKey, orgID := f.orgKey(t)
			workspace := "/api/v2/workspaces/" + f.wsInP.ID

			type cred struct {
				name, token string
				id          uuid.UUID
			}
			creds := []cred{{"user token", userToken, userID}, {"Settings key", orgKey, orgID}}
			logs := map[string][2]string{}
			for _, c := range creds {
				if code, body := f.get(t, c.token, workspace); code != http.StatusOK {
					t.Fatalf("%s before suspension: header read = %d.\nbody: %s", c.name, code, body)
				}
				if code := logsWithQueryToken(t, f.scopedTokensFixture, c.token, f.run.ID, ""); !logReadAuthorized(code) {
					t.Fatalf("%s before suspension: raw ?token= = %d", c.name, code)
				}
				path, query := f.logPaths(t, c.token)
				logs[c.name] = [2]string{path, query}
				for _, p := range []string{path, query} {
					if code, _ := f.get(t, "", p); !logReadAuthorized(code) {
						t.Fatalf("%s before suspension: log-read URL %s = %d", c.name, p, code)
					}
				}
				for name, code := range f.privateRegistry(t, c.token) {
					if code == http.StatusUnauthorized || code == http.StatusForbidden {
						t.Fatalf("%s before suspension: registry %s = %d", c.name, name, code)
					}
				}
				if m, p := f.listsPrivate(t, c.token); !m || !p {
					t.Fatalf("%s before suspension: search and list show the private module %v, %v", c.name, m, p)
				}
			}
			jit, jitID := f.jitToken(t, orgKey, http.StatusCreated)
			regKey, _ := f.registrationKey(t)
			// A just-in-time token and a registration key used before the suspension, as positive
			// controls on separate fixtures.
			ctrlJIT, _ := f.jitToken(t, orgKey, http.StatusCreated)
			if code, _, body := f.register(t, ctrlJIT); code != http.StatusCreated {
				t.Fatalf("control: a just-in-time token registers = %d (%s)", code, body)
			}
			ctrlReg, _ := f.registrationKey(t)
			if code, _, body := f.register(t, ctrlReg); code != http.StatusCreated {
				t.Fatalf("control: a registration key registers = %d (%s)", code, body)
			}

			lastUsedBefore := map[uuid.UUID]*time.Time{userID: f.lastUsed(t, userID), orgID: f.lastUsed(t, orgID)}
			jitExpiry := f.expiresAt(t, jitID)
			f.suspend(t, zstate)

			for _, c := range creds {
				code, body := f.get(t, c.token, workspace)
				refusedAsRevoked(t, c.name+" header read", code, body, revokedDetail)
				if code := logsWithQueryToken(t, f.scopedTokensFixture, c.token, f.run.ID, ""); code != http.StatusUnauthorized {
					t.Errorf("%s raw ?token= = %d, want 401", c.name, code)
				}
				for _, p := range logs[c.name] {
					code, body := f.get(t, "", p)
					refusedAsRevoked(t, c.name+" log-read URL "+p, code, body, "invalid or revoked log token")
				}
				for name, code := range f.privateRegistry(t, c.token) {
					if code != http.StatusUnauthorized {
						t.Errorf("%s registry %s = %d, want 401", c.name, name, code)
					}
				}
				if m, p := f.listsPrivate(t, c.token); m || p {
					t.Errorf("%s search still lists private module %v, provider %v", c.name, m, p)
				}
				if code := f.queueDepth(t, c.token); code != http.StatusUnauthorized {
					t.Errorf("%s queue depth = %d, want 401", c.name, code)
				}
				f.jitToken(t, c.token, http.StatusUnauthorized)
			}
			if code, _, body := f.register(t, jit); code != http.StatusUnauthorized {
				t.Errorf("a suspended owner's just-in-time token registers = %d (%s), want 401", code, body)
			}
			if got := f.expiresAt(t, jitID); (got == nil) != (jitExpiry == nil) || (got != nil && !got.Equal(*jitExpiry)) {
				t.Errorf("the refused just-in-time token's expiry moved from %v to %v: it was used up", jitExpiry, got)
			}
			if code, _, body := f.register(t, regKey); code != http.StatusUnauthorized {
				t.Errorf("a suspended owner's registration key registers = %d (%s), want 401", code, body)
			}
			for id, before := range lastUsedBefore {
				if after := f.lastUsed(t, id); (after == nil) != (before == nil) || (after != nil && !after.Equal(*before)) {
					t.Errorf("a refused request moved key %s's last use from %v to %v", id, before, after)
				}
			}

			f.restore(t)
			for _, c := range creds {
				if code, body := f.get(t, c.token, workspace); code != http.StatusOK {
					t.Errorf("%s after restoration: header read = %d.\nbody: %s", c.name, code, body)
				}
				for _, p := range logs[c.name] {
					if code, _ := f.get(t, "", p); !logReadAuthorized(code) {
						t.Errorf("%s after restoration: log-read URL %s = %d", c.name, p, code)
					}
				}
				if m, p := f.listsPrivate(t, c.token); !m || !p {
					t.Errorf("%s after restoration: search and list show the private module %v, %v", c.name, m, p)
				}
				if code := f.queueDepth(t, c.token); code != http.StatusOK {
					t.Errorf("%s after restoration: queue depth = %d, want 200", c.name, code)
				}
				f.jitToken(t, c.token, http.StatusCreated)
			}
			if code, _, body := f.register(t, jit); code != http.StatusCreated {
				t.Errorf("after restoration the unused just-in-time token registers = %d (%s), want 201", code, body)
			}
			if code, _, body := f.register(t, regKey); code != http.StatusCreated {
				t.Errorf("after restoration the registration key registers = %d (%s), want 201", code, body)
			}
		})
	}
}

// TestIdentityRefusal_RestorationStopsAtWhatWouldHaveFailed: AC-03's limits. A key that expired, a
// just-in-time token used before the suspension, and keys whose owner lost the permission they need
// during the suspension stay refused after restoration.
func TestIdentityRefusal_RestorationStopsAtWhatWouldHaveFailed(t *testing.T) {
	f := setupIdentity(t)
	expiring := time.Now().Add(2 * time.Second)
	k, expiringToken, err := f.keys.CreateUserToken(f.member.ID, "expiring", &expiring)
	if err != nil {
		t.Fatal(err)
	}
	_ = k
	orgKey, _ := f.orgKey(t)
	used, _ := f.jitToken(t, orgKey, http.StatusCreated)
	if code, _, body := f.register(t, used); code != http.StatusCreated {
		t.Fatalf("using the just-in-time token = %d (%s)", code, body)
	}
	regKey, _ := f.registrationKey(t)
	workspace := "/api/v2/workspaces/" + f.wsInP.ID
	if code, body := f.get(t, orgKey, "/api/v2/runs/"+f.run.ID); code != http.StatusOK {
		t.Fatalf("the org key reads the run before = %d.\nbody: %s", code, body)
	}

	f.suspend(t, "USER_STATE_INACTIVE")
	time.Sleep(time.Until(expiring) + 100*time.Millisecond)
	// During the suspension the owner leaves the owners team: no run read, no agent pool permission.
	if err := f.h.db.Where("team_id = ? AND user_id = ?", f.owners, f.member.ID).Delete(&models.TeamMember{}).Error; err != nil {
		t.Fatal(err)
	}
	f.restore(t)

	if code, body := f.get(t, expiringToken, workspace); code != http.StatusUnauthorized {
		t.Errorf("an expired key after restoration = %d, want 401.\nbody: %s", code, body)
	}
	if code, _, body := f.register(t, used); code != http.StatusUnauthorized {
		t.Errorf("a just-in-time token used before the suspension registers = %d (%s), want 401", code, body)
	}
	if code, body := f.get(t, orgKey, "/api/v2/runs/"+f.run.ID); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Errorf("an org key whose owner lost run read = %d, want 403 or 404.\nbody: %s", code, body)
	}
	if code, _, body := f.register(t, regKey); code == http.StatusCreated {
		t.Errorf("a registration key whose owner lost agent pool permission registered (%s)", body)
	}
}

// TestIdentityRefusal_OutageLimit: the personal keys of an active owner, and a log link fetched with
// one, work while Zitadel has been silent for less than the limit, are refused with the revoked token's
// answer past it, and work again once Zitadel answers. An old verdict alone refuses nobody, and none of
// it is an identity change, so no audit event is written.
func TestIdentityRefusal_OutageLimit(t *testing.T) {
	f := setupIdentity(t)
	user, _ := f.userToken(t)
	scoped, _ := f.orgKey(t)
	logPath, logQuery := f.logPaths(t, user)
	path := "/api/v2/workspaces/" + f.wsInP.ID
	for _, step := range []struct {
		name string
		do   func()
		want int
	}{
		{"never checked", func() {}, http.StatusOK},
		{"silent for 11h", func() { f.unanswered(t, 11*time.Hour) }, http.StatusOK},
		{"silent for 13h", func() { f.unanswered(t, 13*time.Hour) }, http.StatusUnauthorized},
		{"answered again", func() { f.restore(t) }, http.StatusOK},
		{"last answer a month ago", func() {
			if err := f.h.db.Model(&models.UserIdentity{}).Where("user_id = ?", f.member.ID).
				Update("verified_at", time.Now().AddDate(0, -1, 0)).Error; err != nil {
				t.Fatal(err)
			}
		}, http.StatusOK},
	} {
		step.do()
		for name, tok := range map[string]string{"user token": user, "scoped key": scoped} {
			code, body := f.get(t, tok, path)
			if code != step.want || (code == http.StatusUnauthorized && !strings.Contains(body, revokedDetail)) {
				t.Errorf("%s, %s: %d, want %d.\nbody: %s", step.name, name, code, step.want, body)
			}
		}
		for _, link := range []string{logPath, logQuery} {
			if code, body := f.get(t, "", link); (code == http.StatusUnauthorized) != (step.want == http.StatusUnauthorized) {
				t.Errorf("%s, log link: %d, want refused = %v.\nbody: %s", step.name, code, step.want == http.StatusUnauthorized, body)
			}
		}
	}
	var events int64
	if err := f.h.db.Model(&models.AuditLog{}).Where("action LIKE 'identity.%' AND resource_ref = ?", f.member.ID.String()).Count(&events).Error; err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Errorf("%d identity events, want none", events)
	}
}

// TestIdentityRefusal_OrganizationCredentialsKeepWorking: AC-04 through the routes. The deactivated
// owner's organization credentials authenticate, an agent token registers and mints a just-in-time
// token that registers, launcher tokens keep heartbeating, and the owner's own personal keys cannot
// read the queue depth or mint.
func TestIdentityRefusal_OrganizationCredentialsKeepWorking(t *testing.T) {
	t.Run("owner deactivated", func(t *testing.T) {
		organizationCredentialsKeepWorking(t, func(f *identityFixture) { f.suspend(t, "USER_STATE_INACTIVE") })
	})
	t.Run("Zitadel silent past the limit", func(t *testing.T) {
		organizationCredentialsKeepWorking(t, func(f *identityFixture) { f.unanswered(t, 13*time.Hour) })
	})
}

// organizationCredentialsKeepWorking checks that stop, which ends the member's personal tokens, leaves
// the organization credentials they created working.
func organizationCredentialsKeepWorking(t *testing.T, stop func(f *identityFixture)) {
	t.Helper()
	f := setupIdentity(t)
	orgKey, _ := f.orgKey(t)
	userToken, _ := f.userToken(t)
	_, orgToken, err := f.keys.CreateOrganizationToken(f.member.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	team := models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "identity-team-" + uuid.NewString()[:6]}
	if err := f.h.db.Create(&team).Error; err != nil {
		t.Fatal(err)
	}
	level := "read"
	if err := f.h.db.Create(&models.TeamWorkspaceAccess{ID: uuid.New(), TeamID: team.ID, WorkspaceID: f.wsInP.ID, Access: &level}).Error; err != nil {
		t.Fatal(err)
	}
	_, teamToken, err := f.keys.CreateTeamToken(f.member.ID, team.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, auditToken, err := f.keys.CreateAuditTrailToken(f.member.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, agentToken, err := f.keys.CreateAgentToken(f.member.ID, f.pool.ID, f.org.ID, "identity agent")
	if err != nil {
		t.Fatal(err)
	}
	code, runnerID, out := f.register(t, agentToken)
	if code != http.StatusCreated {
		t.Fatalf("registering with the agent token before = %d (%s)", code, out)
	}
	launcherToken := strings.SplitN(out, "|", 2)[0]
	if hb := f.heartbeat(t, launcherToken, runnerID); hb >= 300 {
		t.Fatalf("the launcher's heartbeat before = %d", hb)
	}
	for name, tok := range map[string]string{"user token": userToken, "org key": orgKey} {
		if code := f.queueDepth(t, tok); code != http.StatusOK {
			t.Fatalf("%s queue depth before = %d", name, code)
		}
	}

	stop(f)

	for name, path := range map[string][2]string{
		"organization token": {orgToken, "/api/v2/workspaces/" + f.wsInP.ID},
		"team token":         {teamToken, "/api/v2/workspaces/" + f.wsInP.ID},
		"audit-trail token":  {auditToken, "/api/v2/organizations/" + f.org.Name},
	} {
		if code, body := f.get(t, path[0], path[1]); code == http.StatusUnauthorized {
			t.Errorf("the %s of a deactivated owner was refused.\nbody: %s", name, body)
		}
	}
	if hb := f.heartbeat(t, launcherToken, runnerID); hb >= 300 {
		t.Errorf("an existing launcher's heartbeat after its creator's deactivation = %d", hb)
	}
	if code, _, out := f.register(t, agentToken); code != http.StatusCreated {
		t.Errorf("registering with a deactivated owner's agent token = %d (%s)", code, out)
	}
	if code := f.queueDepth(t, agentToken); code != http.StatusOK {
		t.Errorf("the agent token's queue depth = %d, want 200", code)
	}
	jit, jitID := f.jitToken(t, agentToken, http.StatusCreated)
	var origin models.JITTokenOrigin
	if err := f.h.db.First(&origin, "api_key_id = ?", jitID).Error; err != nil || origin.MintedWith != models.JITMintedWithAgentToken {
		t.Errorf("the agent token's just-in-time token origin = %+v, %v; want agent_token", origin, err)
	}
	if code, _, out := f.register(t, jit); code != http.StatusCreated {
		t.Errorf("a just-in-time token minted with the agent token registers = %d (%s)", code, out)
	}
	for name, tok := range map[string]string{"user token": userToken, "org key": orgKey} {
		if code := f.queueDepth(t, tok); code != http.StatusUnauthorized {
			t.Errorf("the deactivated owner's %s reads the queue depth = %d, want 401", name, code)
		}
		f.jitToken(t, tok, http.StatusUnauthorized)
	}

	// A just-in-time token from before origins were recorded counts as personal: refused while its
	// owner is deactivated, and one minted again with the agent token registers.
	originless, originlessID := f.jitToken(t, agentToken, http.StatusCreated)
	if err := f.h.db.Where("api_key_id = ?", originlessID).Delete(&models.JITTokenOrigin{}).Error; err != nil {
		t.Fatal(err)
	}
	if code, _, out := f.register(t, originless); code != http.StatusUnauthorized {
		t.Errorf("an originless just-in-time token of a deactivated owner registers = %d (%s), want 401", code, out)
	}
	replacement, _ := f.jitToken(t, agentToken, http.StatusCreated)
	if code, _, out := f.register(t, replacement); code != http.StatusCreated {
		t.Errorf("its replacement minted with the agent token registers = %d (%s)", code, out)
	}
}
