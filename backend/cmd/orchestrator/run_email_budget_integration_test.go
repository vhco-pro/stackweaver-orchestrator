// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestRunPollAndVerifyRouteShareSMTPBudget(t *testing.T) {
	slot := os.Getenv("TEST_REDIS_DB")
	if slot == "" {
		t.Skip("TEST_REDIS_DB must name the owned Redis test slot")
	}
	if n, err := strconv.Atoi(slot); err != nil || n < 1 || strconv.Itoa(n) != slot {
		t.Fatal("TEST_REDIS_DB must name a nonzero Redis test slot")
	}
	t.Setenv("REDIS_DB", slot)
	t.Setenv("STORAGE_BACKEND", "disabled")
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
	t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "false")
	t.Setenv("STACKWEAVER_APP_URL", "https://stackweaver.example.com/stackweaver/")
	now := time.Date(2026, 12, 1, 0, 59, 59, 0, time.UTC)
	t.Setenv(runEmailPollTime, now.Format(time.RFC3339))

	db := setupSweepDB(t)
	run := seedRunEmailPoll(t, db, "workspace")
	router, token, path := runEmailVerifyRouter(t, db, run, routes.WithRunEmailClock(func() time.Time { return now }))
	reject := polledRunSMTPListener(t)
	rejected := make(chan error, 60)
	go func() {
		for range 60 {
			conn, err := reject.AcceptTCP()
			if err != nil {
				rejected <- err
				return
			}
			_, err = fmt.Fprint(conn, "554 Relay rejected submission\r\n")
			_ = conn.Close()
			rejected <- err
		}
	}()
	runEmailPoll(t)
	if err := <-rejected; err != nil {
		t.Fatalf("waiting for the run's SMTP attempt: %v", err)
	}

	verify := func(want int, detail string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want || !strings.Contains(res.Body.String(), detail) {
			t.Fatalf("Verify = %d %s, want %d with %q", res.Code, res.Body, want, detail)
		}
	}
	for range 59 {
		verify(http.StatusBadGateway, "SMTP relay did not accept the message")
		if err := <-rejected; err != nil {
			t.Fatalf("waiting for a Verify SMTP attempt: %v", err)
		}
	}
	verify(http.StatusTooManyRequests, "60 attempts")
	assertNoRunSMTPConnection(t, reject)

	blocked := &models.Run{
		WorkspaceID: run.WorkspaceID, Status: models.RunStatusErrored, Operation: models.RunOperationPlanOnly,
	}
	insertRunEmailRow(t, db, blocked)
	other := seedRunEmailPoll(t, db, "project")
	ca := tlstest.NewCA(t, "run email budget test CA")
	t.Setenv("SSL_CERT_FILE", tlstest.WriteFile(t, t.TempDir(), "relay-ca.pem", ca.PEM))
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "true")
	listener := polledRunSMTPListener(t)
	cert := ca.Server(t, "127.0.0.1").TLS
	delivered := make(chan error, 1)
	go func() { delivered <- receivePolledRunEmail(listener, cert, other.ID) }()
	runEmailPoll(t)
	if err := <-delivered; err != nil {
		t.Fatal(err)
	}
	assertNoRunSMTPConnection(t, listener)
	if err := db.First(blocked, "id = ?", blocked.ID).Error; err != nil {
		t.Fatal(err)
	}
	if blocked.NotifiedStatus != models.RunStatusErrored {
		t.Errorf("capped organization's run was not processed: notified status = %q", blocked.NotifiedStatus)
	}
	verify(http.StatusTooManyRequests, "60 attempts")
}

func TestRunEmailVerifyRecoversAfterRedisStartupFailure(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "disabled")
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
	t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "false")

	budget := miniredis.RunT(t)
	port, err := strconv.Atoi(budget.Port())
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := queue.Prepare(queue.Config{Host: budget.Host(), Port: port, DB: 1})
	if err != nil {
		t.Fatal(err)
	}
	budget.SetError("ERR Redis unavailable")
	db := setupSweepDB(t)
	run := seedRunEmailPoll(t, db, "workspace")
	router, token, path := runEmailVerifyRouter(t, db, run, routes.WithRedisConfig(prepared))
	relay := polledRunSMTPListener(t)

	verify := func(detail string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != http.StatusBadGateway || !strings.Contains(res.Body.String(), detail) {
			t.Fatalf("Verify = %d %s, want 502 with %q", res.Code, res.Body, detail)
		}
	}
	verify("run email budget is unavailable")
	assertNoRunSMTPConnection(t, relay)
	if err := relay.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}

	budget.SetError("")
	rejected := make(chan error, 1)
	go func() {
		conn, err := relay.AcceptTCP()
		if err == nil {
			defer func() { _ = conn.Close() }()
			_, err = fmt.Fprint(conn, "554 Relay rejected submission\r\n")
		}
		rejected <- err
	}()
	verify("SMTP relay did not accept the message")
	if err := <-rejected; err != nil {
		t.Fatalf("waiting for Verify to reach the relay after Redis recovery: %v", err)
	}
	if keys := budget.DB(1).Keys(); len(keys) != 1 {
		t.Errorf("keys in the prepared Redis database = %v, want one attempt counter", keys)
	}
}

func runEmailVerifyRouter(t *testing.T, db *gorm.DB, run *models.Run, opts ...routes.Option) (*gin.Engine, string, string) {
	t.Helper()
	workspace, err := repository.NewWorkspaceRepository(db).GetByID(run.WorkspaceID)
	if err != nil {
		t.Fatal(err)
	}
	orgID := workspace.Project.OrganizationID
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "run-email-owner-" + uuid.NewString()}
	team := &models.Team{ID: uuid.New(), OrganizationID: orgID, Name: "owners"}
	insertRunEmailRow(t, db, owner)
	insertRunEmailRow(t, db, team)
	insertRunEmailRow(t, db, &models.OrganizationMember{ID: uuid.New(), OrganizationID: orgID, UserID: owner.ID})
	insertRunEmailRow(t, db, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: owner.ID})
	var cfg models.NotificationConfiguration
	if err := db.Where("workspace_id = ? AND name = ?", run.WorkspaceID, "operator@example.com").First(&cfg).Error; err != nil {
		t.Fatal(err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, token, err := keys.CreateUserToken(owner.ID, "run-email-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(key).Error; err != nil {
			t.Errorf("deleting run email test token: %v", err)
		}
	})
	apiAuth := auth.NewService(repository.NewUserRepository(db))
	apiAuth.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	routes.SetupV2Routes(router, db, apiAuth, nil, append([]routes.Option{routes.WithStartupContext(t.Context())}, opts...)...)
	t.Cleanup(func() { repository.SetRunWaker(nil) })
	return router, token, "/api/v2/notification-configurations/" + cfg.ID + "/actions/verify"
}
