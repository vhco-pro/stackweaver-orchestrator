// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"gorm.io/gorm"
)

// connectionHealthFixture serves the health routes of a connection of orgA behind the chain
// routes.go puts in front of every /api/v2 route. A user is named by X-Test-User, a token by its
// Authorization header.
type connectionHealthFixture struct {
	*platformAdminFixture
	conn   models.VCSConnection
	polls  *repository.VCSPollRepository
	health *repository.VCSConnectionHealthRepository
	keys   *apikey.Service
	router *gin.Engine
}

func setupConnectionHealthFixture(t *testing.T, pollingEnabled bool) *connectionHealthFixture {
	t.Helper()
	base := setupPlatformAdminFixture(t)
	base.team(t, base.orgB, "developers", base.plain)
	f := &connectionHealthFixture{
		platformAdminFixture: base,
		conn: models.VCSConnection{
			ID: uuid.New(), OrganizationID: base.orgA.ID, Provider: models.VCSProviderAzureDevOps,
			AccessToken: "pat", AccountName: "acme", AccountType: "organization",
		},
		polls:  repository.NewVCSPollRepository(base.db),
		health: repository.NewVCSConnectionHealthRepository(base.db),
	}
	if err := f.db.Create(&f.conn).Error; err != nil {
		t.Fatalf("creating the connection: %v", err)
	}
	t.Cleanup(func() {
		f.db.Where("organization_id IN ?", []uuid.UUID{f.orgA.ID, f.orgB.ID}).Delete(&models.APIKey{})
		f.db.Where("id = ?", f.conn.ID).Delete(&models.VCSConnection{})
	})

	orgRepo, teamRepo, projectRepo := repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db)
	f.keys = apikey.NewService(repository.NewAPIKeyRepository(f.db), orgRepo, projectRepo, teamRepo)
	authService := auth.NewService(f.users)
	authService.SetAPIKeyService(f.keys)
	permissions := rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo)
	h := NewVCSConnectionHandlerV2(repository.NewVCSConnectionRepository(f.db), orgRepo, authService, nil, permissions)
	h.SetHealth(f.health, f.polls, pollingEnabled)

	gin.SetMode(gin.TestMode)
	f.router = gin.New()
	v2 := f.router.Group("/api/v2")
	authenticate := middleware.AuthMiddleware(authService)
	v2.Use(testUserAuth(), func(c *gin.Context) {
		if c.GetHeader("Authorization") != "" {
			authenticate(c)
		}
	}, middleware.OrgResolutionWall(middleware.NewDBOrgResolver(f.db)))
	v2.GET("/organizations/:name/vcs-connections", h.List)
	v2.GET("/organizations/:name/webhook-events", NewWebhookEventHandlerV2(repository.NewWebhookEventRepository(f.db), orgRepo, authService, permissions).List)
	v2.GET("/vcs-connections/:id", h.Get)
	v2.GET("/vcs-connections/:id/health", h.GetHealth)
	v2.GET("/vcs-connections/:id/poll-states", h.ListPollStates)
	return f
}

// track gives a branch its checkpoint and a workspace that follows it: a poll test that reconciles
// at the same time removes the targets nothing follows.
func (f *connectionHealthFixture) track(t *testing.T, conn *models.VCSConnection, repo, branch string) {
	t.Helper()
	sfx := uuid.NewString()[:8]
	project := models.Project{ID: uuid.New(), OrganizationID: conn.OrganizationID, Name: "health-" + sfx}
	ws := models.Workspace{ProjectID: project.ID, Name: "health-" + sfx, VCSConnectionID: &conn.ID, VCSRepository: repo, VCSBranch: branch}
	for _, row := range []any{&project, &ws} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
	}
	t.Cleanup(func() {
		f.db.Where("id = ?", ws.ID).Delete(&models.Workspace{})
		f.db.Where("id = ?", project.ID).Delete(&models.Project{})
	})
	if _, err := f.polls.EnsureCheckpoint(t.Context(), conn.ID, repo, branch); err != nil {
		t.Fatal(err)
	}
}

// get reads a route of the connection as a user, or with a token.
func (f *connectionHealthFixture) get(t *testing.T, route string, user *models.User, token string) *httptest.ResponseRecorder {
	t.Helper()
	return f.getPath(t, "/api/v2/vcs-connections/"+f.conn.ID.String()+route, user, token)
}

func (f *connectionHealthFixture) getPath(t *testing.T, path string, user *models.User, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	if user != nil {
		req.Header.Set("X-Test-User", user.ID.String())
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// healthAttributes reads the health as a member.
func (f *connectionHealthFixture) healthAttributes(t *testing.T) map[string]any {
	t.Helper()
	rec := f.get(t, "/health", f.member, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET health = %d %s", rec.Code, rec.Body)
	}
	var doc struct {
		Data struct {
			ID         string         `json:"id"`
			Type       string         `json:"type"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Data.Type != "vcs-connection-health" || doc.Data.ID != f.conn.ID.String() {
		t.Errorf("the resource is %s %s, want vcs-connection-health %s", doc.Data.Type, doc.Data.ID, f.conn.ID)
	}
	return doc.Data.Attributes
}

// The health and poll states of a connection answer the members and tokens of its organization and
// nobody else (AC-11).
func TestVCSConnectionHealth_Access(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	token := func(org *models.Organization) string {
		_, plain, err := f.keys.CreateOrganizationToken(f.owner.ID, org.ID, nil)
		if err != nil {
			t.Fatalf("minting the token of %s: %v", org.Name, err)
		}
		return plain
	}
	own, foreign := token(f.orgA), token(f.orgB)
	for _, route := range []string{"/health", "/poll-states"} {
		for _, c := range []struct {
			who   string
			user  *models.User
			token string
			want  int
		}{
			{"a member", f.member, "", http.StatusOK},
			{"a user of another organization", f.plain, "", http.StatusNotFound},
			{"nobody", nil, "", http.StatusUnauthorized},
			{"the organization's token", nil, own, http.StatusOK},
			{"another organization's token", nil, foreign, http.StatusNotFound},
		} {
			if rec := f.get(t, route, c.user, c.token); rec.Code != c.want {
				t.Errorf("GET %s as %s = %d %s, want %d", route, c.who, rec.Code, rec.Body, c.want)
			}
		}
	}
}

// A connection whose provider has not been called reads unknown, with nulls for what is not known.
func TestVCSConnectionHealth_NothingRecorded(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	attrs := f.healthAttributes(t)
	for name, want := range map[string]any{
		"status": "unknown", "rate-limit": nil, "rate-remaining": nil, "rate-reset-at": nil, "rate-observed-at": nil,
		"last-success-at": nil, "last-error-class": nil, "last-error-status": nil, "last-error-at": nil,
		"last-webhook-at": nil, "last-poll-at": nil, "polling-enabled": true, "poll-target-count": 0.0,
	} {
		if got, ok := attrs[name]; !ok || got != want {
			t.Errorf("%s = %v (present %v), want %v", name, got, ok, want)
		}
	}
}

func TestVCSConnectionHealth_Recorded(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	at := time.Now().UTC().Truncate(time.Second)
	limit, remaining, reset := 5000, 400, at.Add(time.Hour)
	if err := f.health.RecordCall(t.Context(), models.VCSCallObservation{
		VCSConnectionID: f.conn.ID, At: at, Succeeded: true, RateLimit: &limit, RateRemaining: &remaining, RateResetAt: &reset,
	}); err != nil {
		t.Fatal(err)
	}
	f.track(t, &f.conn, "acme/infra", "main")
	attrs := f.healthAttributes(t)
	for name, want := range map[string]any{
		"status": "degraded", "rate-limit": 5000.0, "rate-remaining": 400.0, "rate-reset-at": reset.Format(time.RFC3339),
		"rate-observed-at": at.Format(time.RFC3339), "last-success-at": at.Format(time.RFC3339), "poll-target-count": 1.0,
	} {
		if attrs[name] != want {
			t.Errorf("%s = %v, want %v", name, attrs[name], want)
		}
	}
}

// The view says when the operator turned polling off (AC-14).
func TestVCSConnectionHealth_PollingDisabled(t *testing.T) {
	f := setupConnectionHealthFixture(t, false)
	if got := f.healthAttributes(t)["polling-enabled"]; got != false {
		t.Errorf("polling-enabled = %v, want false", got)
	}
}

// Poll states are one page of the connection's branches, by repository and branch, and leave out
// the branches of other connections.
func TestVCSConnectionHealth_PollStates(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	other := models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.orgB.ID, Provider: models.VCSProviderAzureDevOps,
		AccessToken: "pat", AccountName: "other", AccountType: "organization",
	}
	if err := f.db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", other.ID).Delete(&models.VCSConnection{}) })
	for _, b := range []struct {
		conn         *models.VCSConnection
		repo, branch string
	}{{&f.conn, "acme/web", "main"}, {&f.conn, "acme/infra", "prod"}, {&f.conn, "acme/infra", "main"}, {&other, "acme/infra", "secret"}} {
		f.track(t, b.conn, b.repo, b.branch)
	}
	const head = "1111111111111111111111111111111111111111"
	if err := f.db.Model(&models.VCSRefCheckpoint{}).
		Where("branch = 'main' AND target_id IN (SELECT id FROM vcs_poll_targets WHERE vcs_connection_id = ? AND repository = 'acme/infra')", f.conn.ID).
		Updates(map[string]any{"commit": head, "observed_at": time.Now(), "advanced_by": models.VCSChangeSourcePoll}).Error; err != nil {
		t.Fatal(err)
	}
	var target models.VCSPollTarget
	if err := f.db.First(&target, "vcs_connection_id = ? AND repository = 'acme/infra'", f.conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ok, err := f.polls.FinishPoll(t.Context(), target, time.Now().Add(time.Minute), models.VCSErrorNotFound); err != nil || !ok {
		t.Fatalf("recording a failed poll: %v, %v", ok, err)
	}

	rec := f.get(t, "/poll-states?page%5Bsize%5D=2", f.member, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET poll-states = %d %s", rec.Code, rec.Body)
	}
	var doc struct {
		Data []struct {
			Type       string         `json:"type"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
		Meta struct {
			Pagination map[string]any `json:"pagination"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Data) != 2 || doc.Meta.Pagination["total-count"] != 3.0 || doc.Meta.Pagination["total-pages"] != 2.0 {
		t.Fatalf("the first page is %s, want two of three states", rec.Body)
	}
	seen, unseen := doc.Data[0], doc.Data[1]
	if seen.Type != "vcs-poll-states" {
		t.Errorf("type = %q, want vcs-poll-states", seen.Type)
	}
	for name, want := range map[string]any{
		"repository": "acme/infra", "branch": "main", "commit": head, "advanced-by": "poll",
		"last-error-class": "not_found", "consecutive-failures": 1.0,
	} {
		if seen.Attributes[name] != want {
			t.Errorf("%s = %v, want %v", name, seen.Attributes[name], want)
		}
	}
	if seen.Attributes["observed-at"] == nil || seen.Attributes["next-poll-at"] == nil {
		t.Errorf("observed-at and next-poll-at are %v and %v, want times", seen.Attributes["observed-at"], seen.Attributes["next-poll-at"])
	}
	for name, want := range map[string]any{"branch": "prod", "commit": nil, "observed-at": nil, "advanced-by": nil} {
		if got, ok := unseen.Attributes[name]; !ok || got != want {
			t.Errorf("%s of a branch not observed yet = %v (present %v), want %v", name, got, ok, want)
		}
	}
	if strings.Contains(f.get(t, "/poll-states", f.member, "").Body.String(), "secret") {
		t.Error("the list shows a branch of another connection")
	}
	if err := f.db.First(&target, "id = ?", target.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ok, err := f.polls.FinishPoll(t.Context(), target, time.Now().Add(time.Minute), repository.VCSPollErrorDispatch); err != nil || !ok {
		t.Fatalf("recording a failed dispatch: %v, %v", ok, err)
	}
	rec = f.get(t, "/poll-states?page%5Bsize%5D=2", f.member, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET poll-states after failed dispatch = %d %s", rec.Code, rec.Body)
	}
	doc.Data = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Data) != 2 || doc.Data[0].Attributes["last-error-class"] != "server" || doc.Data[0].Attributes["consecutive-failures"] != 1.0 {
		t.Errorf("poll states after a dispatch failure = %s, want one visible failure with class server", rec.Body)
	}
}

// What a provider answers, and the URL it was asked at, never reach the view: an error is a class
// and a status (AC-11).
func TestVCSConnectionHealth_ErrorHoldsNoResponseText(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	const secret = "ghp_0123456789abcdefghijABCDEFGHIJ012345" //nolint:gosec // G101: a token-shaped string, not a credential.
	asked := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.String()
		http.Error(w, "the token "+secret+" broke the server", http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)
	manager := &vcs.AzureDevOpsManager{}
	manager.SetEndpoint(server.URL)
	manager.SetObserver(vcs.NewObserver(f.health.RecordCall))
	registry := vcs.NewProviderRegistry(nil, manager, nil, nil)
	provider, err := registry.GetProvider(&f.conn)
	if err != nil {
		t.Fatal(err)
	}
	poller, ok := provider.(vcs.RepositoryPoller)
	if !ok {
		t.Fatalf("%T cannot be polled", provider)
	}
	_, err = poller.BranchHeads(t.Context(), &f.conn, "acme", secret, map[string]string{"main": ""})
	var call *vcs.CallError
	if !errors.As(err, &call) || !strings.Contains(asked, secret) {
		t.Fatalf("BranchHeads asked %q and returned %v, want a failed call to a URL with the string", asked, err)
	}
	f.track(t, &f.conn, "acme/infra", "main")
	var target models.VCSPollTarget
	if err := f.db.First(&target, "vcs_connection_id = ?", f.conn.ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := f.polls.FinishPoll(t.Context(), target, time.Now(), call.Class); err != nil {
		t.Fatal(err)
	}

	attrs := f.healthAttributes(t)
	if attrs["last-error-class"] != "server" || attrs["last-error-status"] != 502.0 || attrs["status"] != "degraded" {
		t.Errorf("the failed call reads %v, want degraded after a server error 502", attrs)
	}
	for _, route := range []string{"/health", "/poll-states"} {
		if body := f.get(t, route, f.member, "").Body.String(); strings.Contains(body, secret) {
			t.Errorf("GET %s shows the provider's text: %s", route, body)
		}
	}
}

// attributesByID reads a list as a user and returns each resource's attributes.
func (f *connectionHealthFixture) attributesByID(t *testing.T, user *models.User, path string) map[string]map[string]any {
	t.Helper()
	rec := f.getPath(t, path, user, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
	}
	var doc struct {
		Data []struct {
			ID         string         `json:"id"`
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	byID := map[string]map[string]any{}
	for _, r := range doc.Data {
		byID[r.ID] = r.Attributes
	}
	return byID
}

// The connections of an organization carry their health status, read in one query however many there
// are, and so does a single connection (AC-11).
func TestVCSConnectionHealth_StatusOnConnections(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	uncalled := models.VCSConnection{
		ID: uuid.New(), OrganizationID: f.orgA.ID, Provider: models.VCSProviderGitHub,
		AccessToken: "pat", AccountName: "uncalled", AccountType: "organization",
	}
	if err := f.db.Create(&uncalled).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", uncalled.ID).Delete(&models.VCSConnection{}) })
	if err := f.health.RecordCall(t.Context(), models.VCSCallObservation{
		VCSConnectionID: f.conn.ID, At: time.Now(), ErrorClass: models.VCSErrorAuth, ErrorStatus: http.StatusUnauthorized, Failures: 1,
	}); err != nil {
		t.Fatal(err)
	}

	reads := 0
	const count = "count_vcs_reads"
	if err := f.db.Callback().Query().After("gorm:query").Register(count, func(tx *gorm.DB) {
		if tx.Statement.Table == "vcs_connections" {
			reads++
		}
	}); err != nil {
		t.Fatal(err)
	}
	list := f.attributesByID(t, f.member, "/api/v2/organizations/"+f.orgA.Name+"/vcs-connections")
	if err := f.db.Callback().Query().Remove(count); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Errorf("listing two connections made %d queries for them and their health, want 1", reads)
	}
	if got := list[f.conn.ID.String()]["health-status"]; got != "failing" {
		t.Errorf("health-status of a connection whose credential is refused = %v, want failing", got)
	}
	if got := list[uncalled.ID.String()]["health-status"]; got != "unknown" {
		t.Errorf("health-status of a connection not called yet = %v, want unknown", got)
	}

	var doc struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(f.get(t, "", f.member, "").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Data.Attributes["health-status"]; got != "failing" {
		t.Errorf("health-status of the connection alone = %v, want failing", got)
	}
}

// An event says whether a webhook delivered it or a poll found it (AC-13).
func TestWebhookEvents_Source(t *testing.T) {
	f := setupConnectionHealthFixture(t, true)
	want := map[string]string{}
	for _, source := range []string{models.VCSChangeSourceWebhook, models.VCSChangeSourcePoll} {
		event := models.WebhookEvent{
			ID: uuid.New(), OrganizationID: &f.orgA.ID, EventType: "push", Provider: "github",
			Repository: "acme/infra", Status: "processed", Source: source, DeliveredAt: time.Now(),
		}
		if err := f.db.Create(&event).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Where("id = ?", event.ID).Delete(&models.WebhookEvent{}) })
		want[event.ID.String()] = source
	}
	events := f.attributesByID(t, f.owner, "/api/v2/organizations/"+f.orgA.Name+"/webhook-events")
	for id, source := range want {
		if got := events[id]["source"]; got != source {
			t.Errorf("source = %v, want %s", got, source)
		}
	}
}
