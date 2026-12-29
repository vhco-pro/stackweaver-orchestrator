// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Team sync at the IdP check: when a session request carries an IdP intent and Zitadel accepts it,
// the proxy applies that sign-in's groups answer to the user the session names before it answers,
// and answers with Zitadel's response whatever became of the added work.
//
// Each test runs in a copy of the package's migrated audit template (audittest.Run in TestMain).

//go:build integration

package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const (
	ssoIDP         = "idp-main"
	ssoDeclaredIDP = "idp-declared"
	ssoZitadelOrg  = "zorg-1"
)

// fakeIntent is an IdP intent the fake Zitadel holds.
type fakeIntent struct {
	token string
	// userID is the Zitadel user the intent is linked to, "" for a provider account no user is
	// linked to yet; externalID is that provider account.
	userID, externalID string
	// response is what retrieving the intent answers.
	response map[string]any
	used     bool
}

type fakeZitadelUser struct {
	email    string
	active   bool
	verified bool
	password string
	// links are the provider accounts linked to the user.
	links []string
}

type fakeZitadelSession struct {
	userID         string
	intentVerified bool
	token          string
}

// fakeZitadel is the part of Zitadel the session routes and the sync read. Like Zitadel's
// CheckIntent, it accepts an intent for a session only when the intent is linked to the session's
// user, or carries no user and the session's user is linked to its provider account. It answers an
// error when any submitted check fails, and refuses a field spelled both ways, as ProtoJSON does.
type fakeZitadel struct {
	t  *testing.T
	mu sync.Mutex

	intents   map[string]*fakeIntent
	users     map[string]*fakeZitadelUser
	sessions  map[string]*fakeZitadelSession
	providers []string
	// fail makes the first request whose "METHOD path" starts with a key answer that status; delay
	// holds such requests back first.
	fail  map[string]int
	delay map[string]time.Duration
	// on runs when a request whose "METHOD path" starts with a key arrives, before it is answered.
	on map[string]func()
	// calls lists every request as "METHOD path?query"; started is when each began.
	calls   []string
	started []time.Time
	seq     int

	*httptest.Server
}

func newFakeZitadel(t *testing.T) *fakeZitadel {
	t.Helper()
	z := &fakeZitadel{
		t: t, intents: map[string]*fakeIntent{}, users: map[string]*fakeZitadelUser{}, sessions: map[string]*fakeZitadelSession{},
		providers: []string{ssoIDP, ssoDeclaredIDP}, fail: map[string]int{}, delay: map[string]time.Duration{}, on: map[string]func(){},
	}
	z.Server = httptest.NewServer(http.HandlerFunc(z.serve))
	t.Cleanup(z.Close)
	return z
}

func (z *fakeZitadel) called(prefix string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := 0
	for _, c := range z.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// startedAt is when the first request with this prefix began, and whether there was one.
func (z *fakeZitadel) startedAt(prefix string) (time.Time, bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for i, c := range z.calls {
		if strings.HasPrefix(c, prefix) {
			return z.started[i], true
		}
	}
	return time.Time{}, false
}

func (z *fakeZitadel) serve(w http.ResponseWriter, r *http.Request) {
	key := r.Method + " " + r.URL.Path
	call := key
	if r.URL.RawQuery != "" {
		call += "?" + r.URL.RawQuery
	}
	z.mu.Lock()
	z.calls = append(z.calls, call)
	z.started = append(z.started, time.Now())
	var wait time.Duration
	status := 0
	for prefix, d := range z.delay {
		if strings.HasPrefix(key, prefix) {
			wait = d
		}
	}
	for prefix, s := range z.fail {
		if strings.HasPrefix(key, prefix) {
			status = s
		}
	}
	var hook func()
	for prefix, fn := range z.on {
		if strings.HasPrefix(key, prefix) {
			hook = fn
		}
	}
	z.mu.Unlock()
	if hook != nil {
		hook()
	}
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-r.Context().Done():
			return
		}
	}
	raw, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"code":13,"message":"injected failure"}`))
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	code, body := z.answer(r, raw)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func refused(msg string) (int, map[string]any) {
	return http.StatusBadRequest, map[string]any{"code": 3, "message": msg}
}

func (z *fakeZitadel) answer(r *http.Request, raw []byte) (int, map[string]any) {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/v2/idp_intents/"):
		in, ok := z.intents[strings.TrimPrefix(path, "/v2/idp_intents/")]
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		if !ok || req["idpIntentToken"] != in.token {
			return http.StatusNotFound, map[string]any{"code": 5, "message": "intent not found"}
		}
		return http.StatusOK, in.response
	case r.Method == http.MethodPost && path == "/v2/sessions":
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		checks, _ := req["checks"].(map[string]any)
		userCheck, _ := checks["user"].(map[string]any)
		userID, _ := userCheck["userId"].(string)
		if login, _ := userCheck["loginName"].(string); login != "" {
			for id, u := range z.users {
				if u.email == login {
					userID = id
				}
			}
		}
		if _, ok := z.users[userID]; !ok {
			return http.StatusNotFound, map[string]any{"code": 5, "message": "user not found"}
		}
		s := &fakeZitadelSession{userID: userID}
		if code, body := z.check(s, checks); code != 0 {
			return code, body
		}
		z.seq++
		id := "sess-" + uuid.NewString()[:8]
		s.token = "token-" + uuid.NewString()[:8]
		z.sessions[id] = s
		return http.StatusCreated, map[string]any{"details": map[string]any{"sequence": z.seq}, "sessionId": id, "sessionToken": s.token}
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/v2/sessions/"):
		s, ok := z.sessions[strings.TrimPrefix(path, "/v2/sessions/")]
		if !ok {
			return http.StatusNotFound, map[string]any{"code": 5, "message": "session not found"}
		}
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		checks, _ := req["checks"].(map[string]any)
		trial := *s
		if code, body := z.check(&trial, checks); code != 0 {
			return code, body
		}
		*s = trial
		s.token = "token-" + uuid.NewString()[:8]
		return http.StatusOK, map[string]any{"details": map[string]any{"sequence": z.seq}, "sessionToken": s.token}
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v2/sessions/"):
		s, ok := z.sessions[strings.TrimPrefix(path, "/v2/sessions/")]
		if !ok {
			return http.StatusNotFound, map[string]any{"code": 5, "message": "session not found"}
		}
		factors := map[string]any{"user": map[string]any{"id": s.userID, "organizationId": ssoZitadelOrg, "verifiedAt": "2026-12-01T10:00:00Z"}}
		if s.intentVerified {
			factors["intent"] = map[string]any{"verifiedAt": "2026-12-01T10:00:01Z"}
		}
		return http.StatusOK, map[string]any{"session": map[string]any{"factors": factors}}
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/authentication_methods"):
		return http.StatusOK, map[string]any{"authMethodTypes": []string{"AUTHENTICATION_METHOD_TYPE_IDP"}}
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/v2/users/"):
		u, ok := z.users[strings.TrimPrefix(path, "/v2/users/")]
		if !ok {
			return http.StatusNotFound, map[string]any{"code": 5, "message": "user not found"}
		}
		state := "USER_STATE_ACTIVE"
		if !u.active {
			state = "USER_STATE_INACTIVE"
		}
		return http.StatusOK, map[string]any{"user": map[string]any{"state": state, "human": map[string]any{
			"email": map[string]any{"email": u.email, "isVerified": u.verified}, "profile": map[string]any{"displayName": "SSO " + u.email},
		}}}
	case r.Method == http.MethodGet && path == "/v2/settings/login/idps":
		list := make([]map[string]any, 0, len(z.providers))
		for _, id := range z.providers {
			list = append(list, map[string]any{"id": id})
		}
		return http.StatusOK, map[string]any{"identityProviders": list}
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/v2/oidc/auth_requests/"):
		var req struct {
			Session struct{ SessionID, SessionToken string } `json:"session"`
		}
		_ = json.Unmarshal(raw, &req)
		if s, ok := z.sessions[req.Session.SessionID]; !ok || s.token != req.Session.SessionToken {
			return http.StatusBadRequest, map[string]any{"code": 3, "message": "session token is invalid"}
		}
		return http.StatusOK, map[string]any{"callbackUrl": "https://app.example/callback?code=1"}
	default:
		return http.StatusOK, map[string]any{}
	}
}

// check applies a request's password and intent checks to s, and returns a non-zero status when one
// of them fails.
func (z *fakeZitadel) check(s *fakeZitadelSession, checks map[string]any) (int, map[string]any) {
	if pw, ok := checks["password"].(map[string]any); ok {
		if pw["password"] != z.users[s.userID].password {
			return refused("Password is invalid")
		}
	}
	camel, hasCamel := checks["idpIntent"].(map[string]any)
	snake, hasSnake := checks["idp_intent"].(map[string]any)
	if hasCamel && hasSnake {
		return refused("proto: duplicate field idp_intent")
	}
	in := camel
	if hasSnake {
		in = snake
	}
	if in == nil {
		return 0, nil
	}
	for _, pair := range [][2]string{{"idpIntentId", "idp_intent_id"}, {"idpIntentToken", "idp_intent_token"}} {
		if _, a := in[pair[0]]; a {
			if _, b := in[pair[1]]; b {
				return refused("proto: duplicate field " + pair[1])
			}
		}
	}
	id, _ := in["idpIntentId"].(string)
	if id == "" {
		id, _ = in["idp_intent_id"].(string)
	}
	token, _ := in["idpIntentToken"].(string)
	if token == "" {
		token, _ = in["idp_intent_token"].(string)
	}
	intent, ok := z.intents[id]
	if !ok || intent.token != token || intent.used {
		return refused("Intent is invalid")
	}
	linked := false
	for _, l := range z.users[s.userID].links {
		linked = linked || l == intent.externalID
	}
	if (intent.userID != "" && intent.userID != s.userID) || (intent.userID == "" && !linked) {
		return refused("Intent meant for another user")
	}
	intent.used = true
	s.intentVerified = true
	return 0, nil
}

// ssoRig is a proxy in front of a fake Zitadel, with team sync on a database of its own.
type ssoRig struct {
	t *testing.T
	// db seeds and checks; pool is what the proxy and team sync use, the same pool unless the rig
	// is stallable, when pool goes through stall.
	db, pool     *gorm.DB
	stall        *dbtest.StallProxy
	z            *fakeZitadel
	proxy        *AuthProxy
	writeTimeout time.Duration
	org          models.Organization
	team         models.Team
	n            int
}

type ssoRigOption func(*ssoRigConfig)

type ssoRigConfig struct {
	sync         teamsync.Config
	writeTimeout time.Duration
	recorder     coreaudit.Recorder
	// stallable puts a dbtest.StallProxy between the proxy's pool and the database.
	stallable bool
}

func newSSORig(t *testing.T, opts ...ssoRigOption) *ssoRig {
	t.Helper()
	cfg := ssoRigConfig{sync: teamsync.Config{Enabled: true, RemoveFromNonSSOTeams: true}, writeTimeout: 30 * time.Second}
	for _, o := range opts {
		o(&cfg)
	}
	af := audittest.New(t)
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	direct := db
	var stall *dbtest.StallProxy
	if cfg.stallable {
		dsn, err := af.DSN(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		var through string
		stall, through = dbtest.NewStallProxy(t, dsn)
		if db, err = dbtest.Open(t, through, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)}); err != nil {
			t.Fatalf("connect through the stall proxy: %v", err)
		}
	}
	if cfg.recorder == nil {
		cfg.recorder = svcaudit.New(db)
	}
	z := newFakeZitadel(t)
	proxy := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: z.URL, PAT: "pat", ServerWriteTimeout: cfg.writeTimeout})
	proxy.EnableTeamSync(teamsync.NewService(cfg.sync, db, cfg.recorder, proxy), repository.NewUserRepository(db), map[string]bool{ssoDeclaredIDP: true})
	r := &ssoRig{t: t, db: direct, pool: db, stall: stall, z: z, proxy: proxy, writeTimeout: cfg.writeTimeout}
	r.org = models.Organization{ID: uuid.New(), Name: "sso-" + uuid.NewString()[:8]}
	group := "grp-team"
	r.team = models.Team{ID: uuid.New(), OrganizationID: r.org.ID, Name: "team", SSOTeamID: &group}
	for _, row := range []any{&r.org, &r.team, &models.TeamSSOProvider{TeamID: r.team.ID, ProviderID: ssoIDP}} {
		if err := direct.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	return r
}

// member creates a Zitadel user linked to a provider account, with the platform user and its
// membership of the mapped team, and returns the Zitadel user id.
func (r *ssoRig) member() string {
	r.t.Helper()
	id := r.zitadelUser(true)
	u := models.User{ID: uuid.New(), ZitadelSubject: id, Email: r.z.users[id].email}
	for _, row := range []any{&u, &models.OrganizationMember{ID: uuid.New(), OrganizationID: r.org.ID, UserID: u.ID}, &models.TeamMember{ID: uuid.New(), TeamID: r.team.ID, UserID: u.ID}} {
		if err := r.db.Create(row).Error; err != nil {
			r.t.Fatalf("seed %T: %v", row, err)
		}
	}
	return id
}

// zitadelUser creates an active, verified Zitadel user with a password, linked to a provider
// account of its own when linked is set.
func (r *ssoRig) zitadelUser(linked bool) string {
	r.n++
	id := "zuser-" + uuid.NewString()[:8]
	u := &fakeZitadelUser{email: id + "@test.local", active: true, verified: true, password: "correct"}
	if linked {
		u.links = []string{"ext-" + id}
	}
	r.z.users[id] = u
	return id
}

func jwtWith(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + "." + enc([]byte("sig"))
}

// intent stores an intent of provider for the Zitadel user's provider account, whose ID token
// carries claims, and returns the session check that presents it.
func (r *ssoRig) intent(provider, zitadelUser string, claims map[string]any) map[string]any {
	r.t.Helper()
	r.n++
	id := "intent-" + uuid.NewString()[:8]
	in := &fakeIntent{token: "tok-" + id, userID: zitadelUser, externalID: "ext-" + zitadelUser}
	in.response = map[string]any{
		"details": map[string]any{"changeDate": time.Date(2026, 12, 1, 10, r.n, 0, 0, time.UTC).Format(time.RFC3339Nano)},
		"idpInformation": map[string]any{
			"idpId": provider, "userId": in.externalID,
			"oauth": map[string]any{"idToken": jwtWith(r.t, claims)},
		},
		"userId": zitadelUser,
	}
	r.z.intents[id] = in
	return map[string]any{"idpIntentId": id, "idpIntentToken": in.token}
}

func (r *ssoRig) inTeam(zitadelUser string) bool {
	r.t.Helper()
	var n int64
	if err := r.db.Model(&models.TeamMember{}).Where("team_id = ? AND user_id IN (?)", r.team.ID,
		r.db.Model(&models.User{}).Select("id").Where("zitadel_subject = ?", zitadelUser)).Count(&n).Error; err != nil {
		r.t.Fatal(err)
	}
	return n > 0
}

func (r *ssoRig) fences(zitadelUser string) int64 {
	r.t.Helper()
	var n int64
	if err := r.db.Model(&models.SSOGroupFence{}).Where("user_id IN (?)",
		r.db.Model(&models.User{}).Select("id").Where("zitadel_subject = ?", zitadelUser)).Count(&n).Error; err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *ssoRig) events() int64 {
	r.t.Helper()
	var n int64
	if err := r.db.Model(&models.AuditLog{}).Where("organization_id = ? AND action LIKE 'team_sync.%'", r.org.ID).Count(&n).Error; err != nil {
		r.t.Fatal(err)
	}
	return n
}

// create sends POST /auth/sessions and returns the recorder.
func (r *ssoRig) create(checks map[string]any) *httptest.ResponseRecorder {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"checks": checks})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequestWithBody(http.MethodPost, "/auth/sessions", string(raw))
	r.proxy.CreateSession(c)
	return w
}

// update sends PATCH /auth/sessions/:id with the cookies of an earlier response.
func (r *ssoRig) update(sessionID string, cookies []*http.Cookie, checks map[string]any) *httptest.ResponseRecorder {
	r.t.Helper()
	raw, _ := json.Marshal(map[string]any{"checks": checks})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = newTestRequestWithBody(http.MethodPatch, "/auth/sessions/"+sessionID, string(raw))
	c.Params = gin.Params{{Key: "id", Value: sessionID}}
	for _, ck := range cookies {
		c.Request.AddCookie(ck)
	}
	r.proxy.UpdateSession(c)
	return w
}

func sessionIDOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.SessionID == "" {
		t.Fatalf("no session id in %d %s", w.Code, w.Body.String())
	}
	return resp.SessionID
}

// wantZitadelAnswer checks that the browser got what Zitadel answered: the status, and the session
// token Zitadel last issued for that session.
func (r *ssoRig) wantZitadelAnswer(w *httptest.ResponseRecorder, status int, sessionID string) {
	r.t.Helper()
	if w.Code != status {
		r.t.Errorf("the proxy answered %d, want Zitadel's %d (%s)", w.Code, status, w.Body.String())
	}
	if status >= 300 {
		return
	}
	var resp struct {
		SessionID    string `json:"sessionId"`
		SessionToken string `json:"sessionToken"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if sessionID == "" {
		sessionID = resp.SessionID
	}
	if s := r.z.sessions[sessionID]; s == nil || s.token != resp.SessionToken {
		r.t.Errorf("the proxy's answer %s does not carry the token Zitadel issued", w.Body.String())
	}
}

// AC-01, AC-10: a linked user whose provider says they are in no group loses the mapped membership
// at the IdP check, under either spelling of the check, and the browser gets Zitadel's answer.
func TestAuthProxySSO_CreateSessionAppliesTheAnswer(t *testing.T) {
	for _, spelling := range []string{"idpIntent", "idp_intent"} {
		t.Run(spelling, func(t *testing.T) {
			r := newSSORig(t)
			user := r.member()
			check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
			if spelling == "idp_intent" {
				check = map[string]any{"idp_intent_id": check["idpIntentId"], "idp_intent_token": check["idpIntentToken"]}
			}

			w := r.create(map[string]any{"user": map[string]any{"userId": user}, spelling: check})

			r.wantZitadelAnswer(w, http.StatusCreated, "")
			if r.inTeam(user) {
				t.Error("the user is still in the mapped team after an authoritative empty answer")
			}
			if n := r.events(); n != 1 {
				t.Errorf("got %d removal events, want 1", n)
			}
			if n := r.z.called("GET /v2/settings/login/idps"); n != 0 {
				t.Errorf("the login providers were read %d times although no team may follow a sole provider", n)
			}
		})
	}
}

// AC-10: a check spelled both ways is forwarded as it came and Zitadel refuses it; nothing applies.
func TestAuthProxySSO_BothSpellingsApplyNothing(t *testing.T) {
	for _, body := range []func(check map[string]any) map[string]any{
		func(check map[string]any) map[string]any {
			return map[string]any{"idpIntent": check, "idp_intent": check}
		},
		func(check map[string]any) map[string]any {
			return map[string]any{"idpIntent": map[string]any{"idpIntentId": check["idpIntentId"], "idp_intent_id": check["idpIntentId"], "idpIntentToken": check["idpIntentToken"]}}
		},
	} {
		r := newSSORig(t)
		user := r.member()
		checks := body(r.intent(ssoIDP, user, map[string]any{"groups": []string{}}))
		checks["user"] = map[string]any{"userId": user}

		w := r.create(checks)

		r.wantZitadelAnswer(w, http.StatusBadRequest, "")
		if !r.inTeam(user) || r.fences(user) != 0 {
			t.Error("a check spelled both ways changed a membership or wrote a fence")
		}
		if n := r.z.called("POST /v2/idp_intents/"); n != 0 {
			t.Errorf("the proxy read the intent %d times for a check spelled both ways, want none", n)
		}
	}
}

// AC-10, AC-16: an IdP check added to an existing session through PATCH applies to the user that
// session names, the session id coming from the path; the session cookie then carries the new
// token, so the browser finishes signing in without sending one. The same holds when applying the
// answer fails.
func TestAuthProxySSO_UpdateSessionAppliesAndRenewsTheCookie(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    []ssoRigOption
		applied bool
	}{
		{"applied", nil, true},
		{"the apply fails", []ssoRigOption{func(c *ssoRigConfig) { c.recorder = refusingRecorder{} }}, false},
	} {
		for _, spelling := range []string{"idpIntent", "idp_intent"} {
			t.Run(tc.name+" "+spelling, func(t *testing.T) {
				r := newSSORig(t, tc.opts...)
				user := r.member()
				first := r.create(map[string]any{"user": map[string]any{"userId": user}})
				sessionID := sessionIDOf(t, first)
				check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
				if spelling == "idp_intent" {
					check = map[string]any{"idp_intent_id": check["idpIntentId"], "idp_intent_token": check["idpIntentToken"]}
				}

				w := r.update(sessionID, first.Result().Cookies(), map[string]any{spelling: check})

				r.wantZitadelAnswer(w, http.StatusOK, sessionID)
				if got := !r.inTeam(user); got != tc.applied {
					t.Errorf("the membership was removed = %v, want %v", got, tc.applied)
				}

				fin := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(fin)
				c.Request = newTestRequestWithBody(http.MethodPost, "/auth/authrequest/finalize", `{"authRequestId":"V2_1","sessionId":"`+sessionID+`"}`)
				for _, ck := range w.Result().Cookies() {
					c.Request.AddCookie(ck)
				}
				r.proxy.FinalizeAuthRequest(c)
				if fin.Code != http.StatusOK {
					t.Errorf("finalizing with the renewed cookie and no token answered %d (%s), want 200", fin.Code, fin.Body.String())
				}
			})
		}
	}
}

// refusingRecorder refuses every audit event.
type refusingRecorder struct{}

func (refusingRecorder) Record(context.Context, coreaudit.Event) error {
	return errors.New("audit is down")
}

func (refusingRecorder) RecordAll(context.Context, []coreaudit.Event) error {
	return errors.New("audit is down")
}
func (r refusingRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return r }

// AC-10: the answer goes to the user the session's verified factors name. A user named by email is
// accepted only when Zitadel links the provider account to them; a user the proxy created from the
// intent has no platform user yet and gets one; an intent Zitadel refuses applies nothing.
func TestAuthProxySSO_AppliesToTheSessionsVerifiedUser(t *testing.T) {
	t.Run("named by email and linked", func(t *testing.T) {
		r := newSSORig(t)
		user := r.member()
		check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
		r.z.intents[check["idpIntentId"].(string)].userID = "" // Zitadel knows only the provider account

		w := r.create(map[string]any{"user": map[string]any{"loginName": r.z.users[user].email}, "idpIntent": check})

		r.wantZitadelAnswer(w, http.StatusCreated, "")
		if r.inTeam(user) {
			t.Error("the answer was not applied to the user named by email")
		}
	})

	t.Run("named by email and not linked", func(t *testing.T) {
		r := newSSORig(t)
		user, victim := r.member(), r.member()
		check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
		r.z.intents[check["idpIntentId"].(string)].userID = ""

		w := r.create(map[string]any{"user": map[string]any{"loginName": r.z.users[victim].email}, "idpIntent": check})

		r.wantZitadelAnswer(w, http.StatusBadRequest, "")
		if !r.inTeam(victim) || !r.inTeam(user) || r.fences(victim)+r.fences(user) != 0 {
			t.Error("an intent Zitadel refused for the named user changed a membership or wrote a fence")
		}
	})

	t.Run("created from the intent", func(t *testing.T) {
		r := newSSORig(t)
		user := r.zitadelUser(true) // no platform user yet
		check := r.intent(ssoIDP, user, map[string]any{"groups": []string{"grp-team"}})

		w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": check})

		r.wantZitadelAnswer(w, http.StatusCreated, "")
		if !r.inTeam(user) {
			t.Error("the new user was not added to the team their group maps to")
		}
		var created models.User
		if err := r.db.Take(&created, "zitadel_subject = ?", user).Error; err != nil || created.Email != r.z.users[user].email {
			t.Errorf("the platform user = %+v (%v), want one with Zitadel's email", created, err)
		}
	})

	t.Run("an inactive user or an unverified email", func(t *testing.T) {
		for _, spoil := range []func(u *fakeZitadelUser){func(u *fakeZitadelUser) { u.active = false }, func(u *fakeZitadelUser) { u.verified = false }} {
			r := newSSORig(t)
			user := r.member()
			spoil(r.z.users[user])

			w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})

			r.wantZitadelAnswer(w, http.StatusCreated, "")
			if !r.inTeam(user) || r.fences(user) != 0 {
				t.Error("an answer was applied for a user who is not active with a verified email")
			}
		}
	})
}

// AC-02: a password check never changes a membership and reads no intent, on a fresh session and on
// one that carried an IdP check before. A PATCH with a password and an intent applies when Zitadel
// accepts both and nothing when it refuses one.
func TestAuthProxySSO_PasswordChecks(t *testing.T) {
	r := newSSORig(t)
	user := r.member()

	fresh := r.create(map[string]any{"user": map[string]any{"userId": user}})
	sessionID := sessionIDOf(t, fresh)
	w := r.update(sessionID, fresh.Result().Cookies(), map[string]any{"password": map[string]any{"password": "correct"}})
	r.wantZitadelAnswer(w, http.StatusOK, sessionID)

	// A session that carried an IdP check which kept the membership, then a password check.
	viaIDP := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{"grp-team"}})})
	idpSession := sessionIDOf(t, viaIDP)
	reads := r.z.called("POST /v2/idp_intents/")
	w = r.update(idpSession, viaIDP.Result().Cookies(), map[string]any{"password": map[string]any{"password": "correct"}})
	r.wantZitadelAnswer(w, http.StatusOK, idpSession)
	if !r.inTeam(user) {
		t.Error("a password check removed a membership")
	}
	if n := r.z.called("POST /v2/idp_intents/"); n != reads {
		t.Errorf("a password check read an intent (%d reads, %d before)", n, reads)
	}

	// Password and intent together: refused with a wrong password, applied with the right one.
	both := r.create(map[string]any{"user": map[string]any{"userId": user}})
	bothID := sessionIDOf(t, both)
	check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
	w = r.update(bothID, both.Result().Cookies(), map[string]any{"password": map[string]any{"password": "wrong"}, "idpIntent": check})
	r.wantZitadelAnswer(w, http.StatusBadRequest, bothID)
	if !r.inTeam(user) {
		t.Error("a refused password and intent check removed a membership")
	}
	w = r.update(bothID, both.Result().Cookies(), map[string]any{"password": map[string]any{"password": "correct"}, "idpIntent": check})
	r.wantZitadelAnswer(w, http.StatusOK, bothID)
	if r.inTeam(user) {
		t.Error("an accepted password and intent check did not apply the answer")
	}
}

// AC-02, AC-03: through CreateSession, a malformed or unreadable answer changes nothing even from a
// declared provider, and a declared provider's answer without a group claim removes the membership.
func TestAuthProxySSO_AnswersThatAreNotAuthoritative(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answer  func(info map[string]any)
		removed bool
	}{
		{"malformed", func(info map[string]any) { info["rawInformation"] = map[string]any{"groups": map[string]any{"x": 1}} }, false},
		{"unreadable", func(info map[string]any) { info["oauth"] = map[string]any{"idToken": "abc"} }, false},
		{"no claim from a declared provider", func(map[string]any) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSSORig(t)
			if err := r.db.Model(&models.TeamSSOProvider{}).Where("team_id = ?", r.team.ID).Update("provider_id", ssoDeclaredIDP).Error; err != nil {
				t.Fatal(err)
			}
			user := r.member()
			check := r.intent(ssoDeclaredIDP, user, map[string]any{"sub": "x"})
			tc.answer(r.z.intents[check["idpIntentId"].(string)].response["idpInformation"].(map[string]any))

			w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": check})

			r.wantZitadelAnswer(w, http.StatusCreated, "")
			if got := !r.inTeam(user); got != tc.removed {
				t.Errorf("the membership was removed = %v, want %v", got, tc.removed)
			}
		})
	}
}

// AC-12: with team sync off, neither route does any of the added work.
func TestAuthProxySSO_SyncOffDoesNothingExtra(t *testing.T) {
	r := newSSORig(t, func(c *ssoRigConfig) { c.sync.Enabled = false })
	user := r.member()

	w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})
	r.wantZitadelAnswer(w, http.StatusCreated, "")
	sessionID := sessionIDOf(t, w)
	w = r.update(sessionID, w.Result().Cookies(), map[string]any{"idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})
	r.wantZitadelAnswer(w, http.StatusOK, sessionID)

	if !r.inTeam(user) || r.fences(user) != 0 {
		t.Error("team sync is off and a membership changed or a fence was written")
	}
	for _, added := range []string{"POST /v2/idp_intents/", "GET /v2/users/", "GET /v2/settings/login/idps"} {
		if n := r.z.called(added); n != 0 {
			t.Errorf("team sync is off and the proxy called %s %d times", added, n)
		}
	}
}

// AC-12: a failure while reading the intent, the session or the user leaves Zitadel's answer as it
// was and writes no fence, membership or event; a failure of the apply after the fence leaves the
// fence advanced and everything else as it was.
func TestAuthProxySSO_FailuresLeaveZitadelsAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(r *ssoRig)
		opts  []ssoRigOption
		fence int64
	}{
		{"the intent read fails", func(r *ssoRig) { r.z.fail["POST /v2/idp_intents/"] = http.StatusInternalServerError }, nil, 0},
		{"the user read fails", func(r *ssoRig) { r.z.fail["GET /v2/users/"] = http.StatusInternalServerError }, nil, 0},
		{"the apply fails after the fence", func(*ssoRig) {}, []ssoRigOption{func(c *ssoRigConfig) { c.recorder = refusingRecorder{} }}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSSORig(t, tc.opts...)
			user := r.member()
			tc.spoil(r)

			w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})

			r.wantZitadelAnswer(w, http.StatusCreated, "")
			if !r.inTeam(user) {
				t.Error("the membership changed although the added work failed")
			}
			if n := r.fences(user); n != tc.fence {
				t.Errorf("got %d fences, want %d", n, tc.fence)
			}
			if n := r.events(); n != 0 {
				t.Errorf("got %d events, want none", n)
			}
		})
	}

	// The session read: the cookie binding reads the session first, so only the sync's read fails.
	t.Run("the session read fails", func(t *testing.T) {
		r := newSSORig(t)
		user := r.member()
		first := r.create(map[string]any{"user": map[string]any{"userId": user}})
		sessionID := sessionIDOf(t, first)
		r.z.fail["GET /v2/sessions/"] = http.StatusInternalServerError

		w := r.update(sessionID, first.Result().Cookies(), map[string]any{"idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})

		r.wantZitadelAnswer(w, http.StatusOK, sessionID)
		if !r.inTeam(user) || r.fences(user) != 0 || r.events() != 0 {
			t.Error("a failed session read changed a membership, a fence or the audit trail")
		}
	})
}

// AC-12 (review F-04): an intent response longer than the classifier accepts is not read to its end
// and nothing is applied for it; the browser still gets Zitadel's answer.
func TestAuthProxySSO_OversizedIntentAppliesNothing(t *testing.T) {
	r := newSSORig(t)
	user := r.member()
	check := r.intent(ssoIDP, user, map[string]any{"groups": []string{}})
	info := r.z.intents[check["idpIntentId"].(string)].response["idpInformation"].(map[string]any)
	info["rawInformation"] = map[string]any{"padding": strings.Repeat("x", teamsync.MaxIntentBytes+1)}

	w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": check})

	r.wantZitadelAnswer(w, http.StatusCreated, "")
	if !r.inTeam(user) || r.fences(user) != 0 || r.events() != 0 {
		t.Error("an oversized intent response changed a membership, a fence or the audit trail")
	}
	if n := r.z.called("GET /v2/users/"); n != 0 {
		t.Errorf("the user was read %d times for an intent that could not be read", n)
	}
}

// AC-08: a team with a group ID and no provider is left alone at the identity provider check, and
// the login providers are not read. Where the operator lets such teams follow the sole provider, the
// list is read for the user's own Zitadel organization and the team follows it.
func TestAuthProxySSO_TeamWithoutProvider(t *testing.T) {
	for _, follow := range []bool{false, true} {
		r := newSSORig(t, func(c *ssoRigConfig) { c.sync.FollowSoleProvider = follow })
		r.z.providers = []string{ssoIDP}
		if err := r.db.Delete(&models.TeamSSOProvider{}, "team_id = ?", r.team.ID).Error; err != nil {
			t.Fatal(err)
		}
		user := r.member()

		w := r.create(map[string]any{"user": map[string]any{"userId": user}, "idpIntent": r.intent(ssoIDP, user, map[string]any{"groups": []string{}})})

		r.wantZitadelAnswer(w, http.StatusCreated, "")
		if got := !r.inTeam(user); got != follow {
			t.Errorf("setting %v: the member of a team without a provider was removed = %v", follow, got)
		}
		want := 0
		if follow {
			want = 1
		}
		if n := r.z.called("GET /v2/settings/login/idps?ctx.orgId=" + ssoZitadelOrg); n != want {
			t.Errorf("setting %v: the login providers were read %d times for the user's Zitadel organization, want %d", follow, n, want)
		}
	}
}
