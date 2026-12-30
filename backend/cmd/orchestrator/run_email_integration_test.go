// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

const (
	runEmailPollChild = "STACKWEAVER_TEST_RUN_EMAIL_POLL"
	runEmailPollDSN   = "STACKWEAVER_TEST_RUN_EMAIL_POLL_DSN"
	runEmailPollTime  = "STACKWEAVER_TEST_RUN_EMAIL_POLL_TIME"
)

func TestRunEmailPersistedPoll(t *testing.T) {
	db := setupSweepDB(t)

	ca := tlstest.NewCA(t, "run email test CA")
	caFile := tlstest.WriteFile(t, t.TempDir(), "relay-ca.pem", ca.PEM)
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "")
	if err := os.Unsetenv("STACKWEAVER_RUN_SMTP_TLS"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")
	t.Setenv("STACKWEAVER_APP_URL", "https://stackweaver.example.com/stackweaver/")
	if testDB := os.Getenv("TEST_REDIS_DB"); testDB != "" {
		slot, err := strconv.Atoi(testDB)
		if err != nil || slot < 1 {
			t.Fatal("TEST_REDIS_DB must name a nonzero test database")
		}
		t.Setenv("REDIS_DB", testDB)
	} else {
		redis := miniredis.RunT(t)
		t.Setenv("REDIS_HOST", redis.Host())
		t.Setenv("REDIS_PORT", redis.Port())
		t.Setenv("REDIS_DB", "0")
	}

	for _, scope := range []string{"workspace", "project"} {
		t.Run(scope, func(t *testing.T) {
			run := seedRunEmailPoll(t, db, scope)
			listener := polledRunSMTPListener(t)
			cert := ca.Server(t, "127.0.0.1").TLS
			result := make(chan error, 1)
			go func() { result <- receivePolledRunEmail(listener, cert, run.ID) }()

			runEmailPoll(t)
			if err := <-result; err != nil {
				t.Error(err)
			}
			assertNoRunSMTPConnection(t, listener)

			var stored models.Run
			if err := db.First(&stored, "id = ?", run.ID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.NotifiedStatus != models.RunStatusErrored {
				t.Errorf("notified status = %q, want errored", stored.NotifiedStatus)
			}
			runEmailPoll(t)
			assertNoRunSMTPConnection(t, listener)
		})
	}
	for _, scenario := range []struct {
		name string
		cert *tls.Certificate
	}{
		{"missing-starttls", nil},
		{"untrusted-ca", relayCertificate(t, tlstest.NewCA(t, "untrusted relay CA"), "127.0.0.1")},
		{"wrong-hostname", relayCertificate(t, ca, "wrong.example.com")},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			seedRunEmailPoll(t, db, "workspace")
			listener := polledRunSMTPListener(t)
			result := make(chan error, 1)
			go func() { result <- inspectRefusedRunTLS(listener, scenario.cert) }()
			runEmailPoll(t)
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			assertNoRunSMTPConnection(t, listener)
		})
	}

	t.Run("recipient-rejected", func(t *testing.T) {
		run := seedRunEmailPoll(t, db, "project")
		insertRunEmailRow(t, db, &models.NotificationConfiguration{
			WorkspaceID: &run.WorkspaceID, Name: "rejected recipient",
			Destination: models.NotificationDestinationEmail, Enabled: true,
			Triggers:       models.StringArray{models.NotificationTriggerErrored},
			EmailAddresses: models.StringArray{"accepted@example.com", "rejected@example.com"},
		})
		listener := polledRunSMTPListener(t)
		cert := ca.Server(t, "127.0.0.1").TLS
		result := make(chan error, 2)
		go func() {
			result <- inspectRejectedRunRecipient(listener, cert)
			result <- receivePolledRunEmail(listener, cert, run.ID)
		}()
		runEmailPoll(t)
		for range 2 {
			if err := <-result; err != nil {
				t.Error(err)
			}
		}
		assertNoRunSMTPConnection(t, listener)
	})
	t.Run("team-change-request", func(t *testing.T) {
		name := "run-mail-team-" + uuid.NewString()[:8]
		org := &models.Organization{ID: uuid.New(), Name: name}
		team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: name}
		project := &models.Project{OrganizationID: org.ID, Name: name}
		insertRunEmailRow(t, db, org)
		insertRunEmailRow(t, db, project)
		workspace := &models.Workspace{ProjectID: project.ID, Name: name}
		cfg := &models.NotificationConfiguration{
			TeamID: &team.ID, Name: name, Enabled: true, Destination: models.NotificationDestinationEmail,
			Triggers:       models.StringArray{models.NotificationTriggerChangeRequestCreated},
			EmailAddresses: models.StringArray{"operator@example.com"},
		}
		for _, row := range []any{workspace, team, cfg} {
			insertRunEmailRow(t, db, row)
		}
		listener := polledRunSMTPListener(t)
		// If team SMTP is accidentally attempted, the relay rejects immediately
		// so the test observes the connection without waiting for the SMTP timeout.
		observed := make(chan error, 1)
		go func() {
			conn, err := listener.AcceptTCP()
			if err == nil {
				_ = conn.Close()
			}
			observed <- err
		}()
		notifier := notification.NewService(repository.NewNotificationConfigurationRepository(db), nil, "")
		notifier.NotifyChangeRequest(t.Context(), notification.ChangeRequestContext{
			ChangeRequestID: "cr-run-email-test", Organization: org.Name, WorkspaceID: workspace.ID, ProjectID: project.ID,
		}, []uuid.UUID{team.ID})
		if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		var timeout net.Error
		if err := <-observed; !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Errorf("team change request must make no SMTP connection, accept returned %v", err)
		}
	})
}

func seedRunEmailPoll(t *testing.T, db *gorm.DB, scope string) *models.Run {
	t.Helper()
	name := "run-mail-" + uuid.NewString()[:8]
	org := &models.Organization{ID: uuid.New(), Name: name}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: name}
	workspace := &models.Workspace{ProjectID: project.ID, Name: name}
	for _, row := range []any{org, project, workspace} {
		insertRunEmailRow(t, db, row)
	}
	run := &models.Run{
		WorkspaceID: workspace.ID,
		Status:      models.RunStatusPlanning,
		Operation:   models.RunOperationPlanOnly,
	}
	insertRunEmailRow(t, db, run)
	// The planning status is overwritten before either poll observes it.
	if err := db.Model(run).Updates(map[string]any{
		"status": models.RunStatusErrored, "error_message": "test-only-stored-provider-diagnostic",
	}).Error; err != nil {
		t.Fatal(err)
	}

	for _, sub := range []struct {
		recipient string
		trigger   string
		enabled   bool
	}{
		{"operator@example.com", models.NotificationTriggerErrored, true},
		{"disabled@example.com", models.NotificationTriggerErrored, false},
		{"planning@example.com", models.NotificationTriggerPlanning, true},
	} {
		cfg := &models.NotificationConfiguration{
			Name: sub.recipient, Destination: models.NotificationDestinationEmail,
			Enabled: sub.enabled, Triggers: models.StringArray{sub.trigger},
			EmailAddresses: models.StringArray{sub.recipient},
		}
		if scope == "project" {
			cfg.ProjectID = &project.ID
		} else {
			cfg.WorkspaceID = &workspace.ID
		}
		insertRunEmailRow(t, db, cfg)
	}
	return run
}

func insertRunEmailRow(t *testing.T, db *gorm.DB, row any) {
	t.Helper()
	if err := db.Create(row).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Delete(row).Error; err != nil {
			t.Errorf("deleting run email fixture %T: %v", row, err)
		}
	})
}

// A fresh test process prevents the system trust cache in other tests from
// masking the CA selected for this SMTP client.
func runEmailPoll(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunEmailPollChild$", "-test.count=1", "-test.v") //nolint:gosec // os.Args[0] is this test binary
	cmd.Env = append(os.Environ(), "TEST_DATABASE_URL=", runEmailPollChild+"=1", runEmailPollDSN+"="+sweepDB.DSN(t))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run notification poll: %v\n%s", err, out)
	}
}

func TestRunEmailLeavesTimeForProjectWebhook(t *testing.T) {
	t.Setenv("STACKWEAVER_NOTIFICATIONS_ALLOW_PRIVATE", "true")
	t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "false")
	t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")
	f := newDeliveryFixture(t)
	who := f.tenant(t, "run-mail-webhook")
	run := &models.Run{
		WorkspaceID: who.workspace.ID, Status: models.RunStatusErrored, Operation: models.RunOperationPlanOnly,
	}
	webhook := newReceiver(t, false)
	f.create(t, run, &models.NotificationConfiguration{
		WorkspaceID: &who.workspace.ID, Name: "slow SMTP",
		Destination: models.NotificationDestinationEmail, Enabled: true,
		Triggers:       models.StringArray{models.NotificationTriggerErrored},
		EmailAddresses: models.StringArray{"operator@example.com"},
	}, &models.NotificationConfiguration{
		ProjectID: &who.workspace.ProjectID, Name: "project webhook",
		Destination: models.NotificationDestinationGeneric, Enabled: true, URL: webhook.url,
		Triggers: models.StringArray{models.NotificationTriggerErrored},
	})
	listener := polledRunSMTPListener(t)
	connected := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err == nil {
			defer func() { _ = conn.Close() }()
			// A silent relay consumes the time remaining in the run's delivery context.
			_, err = io.Copy(io.Discard, conn)
		}
		connected <- err
	}()
	budget := miniredis.RunT(t)
	notifier := notification.NewService(repository.NewNotificationConfigurationRepository(f.db), nil, "")
	client := redis.NewClient(&redis.Options{Addr: budget.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	notifier.SetRunEmailRedis(client)
	n := &runNotifier{runs: repository.NewRunRepository(f.db), notifier: notifier}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	n.notify(ctx, run.ID)
	if got := webhook.got.Load(); got != 1 {
		t.Errorf("project webhook requests = %d, want 1 before the SMTP deadline", got)
	}
	_ = listener.Close()
	if err := <-connected; err != nil {
		t.Errorf("waiting for the silent SMTP connection: %v", err)
	}
}

func TestRunEmailPollChild(t *testing.T) {
	if os.Getenv(runEmailPollChild) != "1" {
		t.Skip("invoked by the persisted run email test")
	}
	dsn := os.Getenv(runEmailPollDSN)
	if dsn == "" {
		t.Fatal("the poll child requires its throwaway database DSN")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	redisQueue, err := queue.NewRedisQueueFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = redisQueue.Close() })
	n := &runNotifier{
		runs: repository.NewRunRepository(db), lanes: newDeliveryLanes(),
		notifier: newNotificationService(db, nil, redisQueue),
	}
	if value := os.Getenv(runEmailPollTime); value != "" {
		now, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		n.notifier.SetRunEmailClock(func() time.Time { return now })
	}
	n.process(t.Context())
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if !n.lanes.Wait(ctx) {
		t.Fatal("waiting for the run notification lane")
	}
}

func assertNoRunSMTPConnection(t *testing.T, listener *net.TCPListener) {
	t.Helper()
	if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.AcceptTCP()
	if err == nil {
		_ = conn.Close()
		t.Fatal("unexpected SMTP connection")
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal(err)
	}
}

func receivePolledRunEmail(listener *net.TCPListener, cert tls.Certificate, runID string) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	session, err := startTLSRunSMTP(conn, cert)
	if err != nil {
		return err
	}
	for _, step := range []struct{ reply, command string }{
		{"", "EHLO "},
		{"250 OK", "MAIL FROM:<stackweaver@example.com>"},
		{"250 OK", "RCPT TO:<operator@example.com>"},
		{"250 OK", "DATA"},
	} {
		if err := smtpExpect(session, step.reply, step.command); err != nil {
			return err
		}
	}
	if err := session.PrintfLine("354 Send message"); err != nil {
		return err
	}
	body, err := session.ReadDotBytes()
	if err != nil {
		return err
	}
	if err := smtpExpect(session, "250 Accepted", "QUIT"); err != nil {
		return err
	}
	if err := session.PrintfLine("221 Goodbye"); err != nil {
		return err
	}
	message, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return err
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil {
		return err
	}
	content := string(decoded)
	if !strings.Contains(message.Header.Get("Subject"), "run:errored") ||
		!strings.Contains(content, "https://stackweaver.example.com/stackweaver/app/") ||
		!strings.Contains(content, "/runs/"+runID) {
		return errors.New("SMTP message lacked the errored status or authenticated run link")
	}
	if strings.Contains(content, "test-only-stored-provider-diagnostic") {
		return errors.New("SMTP message included the stored diagnostic")
	}
	return nil
}

func smtpExpect(session *textproto.Conn, reply, command string) error {
	if reply != "" {
		if err := session.PrintfLine("%s", reply); err != nil {
			return err
		}
	}
	line, err := session.ReadLine()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, command) {
		return fmt.Errorf("SMTP command %q, want %q", line, command)
	}
	return nil
}

func polledRunSMTPListener(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_RUN_SMTP_HOST", listener.Addr().String())
	return listener
}

func relayCertificate(t *testing.T, ca *tlstest.CA, host string) *tls.Certificate {
	t.Helper()
	pair := ca.Server(t, host)
	return &pair.TLS
}

func startTLSRunSMTP(conn net.Conn, cert tls.Certificate) (*textproto.Conn, error) {
	session := textproto.NewConn(conn)
	if err := smtpExpect(session, "220 localhost ESMTP", "EHLO "); err != nil {
		return nil, err
	}
	if err := smtpExpect(session, "250-localhost\r\n250 STARTTLS", "STARTTLS"); err != nil {
		return nil, err
	}
	secure, err := upgradeRunSMTP(session, conn, cert)
	if err != nil {
		return nil, err
	}
	return textproto.NewConn(secure), nil
}

func upgradeRunSMTP(session *textproto.Conn, conn net.Conn, cert tls.Certificate) (*tls.Conn, error) {
	if err := session.PrintfLine("220 Ready for TLS"); err != nil {
		return nil, err
	}
	secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	return secure, secure.Handshake()
}

func inspectRefusedRunTLS(listener *net.TCPListener, cert *tls.Certificate) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	session := textproto.NewConn(conn)
	if err := smtpExpect(session, "220 localhost ESMTP", "EHLO "); err != nil {
		return err
	}
	if cert == nil {
		if err := session.PrintfLine("250 localhost"); err != nil {
			return err
		}
		return expectRunSMTPDisconnect(session)
	}
	if err := smtpExpect(session, "250-localhost\r\n250 STARTTLS", "STARTTLS"); err != nil {
		return err
	}
	if _, err := upgradeRunSMTP(session, conn, *cert); err == nil {
		return errors.New("client accepted an invalid SMTP server certificate")
	} else if !strings.Contains(err.Error(), "remote error: tls:") {
		return fmt.Errorf("expected a TLS alert from the client: %w", err)
	}
	return nil
}

func inspectRejectedRunRecipient(listener *net.TCPListener, cert tls.Certificate) error {
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	session, err := startTLSRunSMTP(conn, cert)
	if err != nil {
		return err
	}
	for _, step := range []struct{ reply, command string }{
		{"", "EHLO "},
		{"250 OK", "MAIL FROM:<stackweaver@example.com>"},
		{"250 OK", "RCPT TO:<accepted@example.com>"},
		{"250 OK", "RCPT TO:<rejected@example.com>"},
	} {
		if err := smtpExpect(session, step.reply, step.command); err != nil {
			return err
		}
	}
	if err := session.PrintfLine("550 Recipient refused"); err != nil {
		return err
	}
	return expectRunSMTPDisconnect(session)
}

func expectRunSMTPDisconnect(session *textproto.Conn) error {
	line, err := session.ReadLine()
	if errors.Is(err, io.EOF) {
		return nil
	}
	return fmt.Errorf("expected SMTP disconnect before message delivery, got %q (%v)", line, err)
}
