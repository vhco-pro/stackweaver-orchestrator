// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/queue"
)

func TestRunEmailVerify(t *testing.T) {
	f := newNotificationConfigFixture(t)
	t.Setenv("STACKWEAVER_RUN_SMTP_HOST", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
	t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "false")
	t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
	t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")

	for _, route := range f.routes {
		t.Run(route.scope, func(t *testing.T) {
			trigger := "run:errored"
			if route.scope == "team" {
				trigger = "change_request:created"
			}
			code, id, _ := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", map[string]any{
				"name": "verify mail", "destination-type": "email", "enabled": false,
				"triggers": []string{trigger}, "email-addresses": []string{"operator@example.com"},
			})
			if code != http.StatusCreated {
				t.Fatalf("create = %d, want 201", code)
			}
			*f.configIDs = append(*f.configIDs, id)
			path := "/api/v2/notification-configurations/" + id + "/actions/verify"

			verify := func(t *testing.T, status int, detail string, timeout time.Duration) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				defer cancel()
				rec := httptest.NewRecorder()
				f.router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil))
				if rec.Code != status || !strings.Contains(rec.Body.String(), detail) {
					t.Errorf("Verify response = %d %s, want %d with %q", rec.Code, rec.Body, status, detail)
				}
				if strings.Contains(rec.Body.String(), "private-relay-diagnostic") {
					t.Error("Verify response includes a relay diagnostic")
				}
			}
			if route.scope == "team" {
				verify(t, http.StatusOK, id, time.Second)
				return
			}
			t.Run("missing relay", func(t *testing.T) {
				verify(t, http.StatusBadGateway, "Delivery Failed", time.Second)
			})
			t.Run("accepted then disconnected", func(t *testing.T) {
				withVerifyRelay(t, func(s *textproto.Conn) error {
					for _, step := range []struct{ reply, command string }{
						{"220 localhost ESMTP", "EHLO "},
						{"250 OK", "MAIL FROM:<stackweaver@example.com>"},
						{"250 OK", "RCPT TO:<operator@example.com>"},
						{"250 OK", "DATA"},
					} {
						if err := s.PrintfLine("%s", step.reply); err != nil {
							return err
						}
						line, err := s.ReadLine()
						if err != nil {
							return err
						}
						if !strings.HasPrefix(line, step.command) {
							return errors.New("unexpected SMTP command: " + line)
						}
					}
					if err := s.PrintfLine("354 Send message"); err != nil {
						return err
					}
					body, err := s.ReadDotBytes()
					if err != nil {
						return err
					}
					if !strings.Contains(string(body), "Verification notification from Stackweaver") {
						return errors.New("missing synthetic verification message")
					}
					return s.PrintfLine("250 Accepted")
				})
				verify(t, http.StatusOK, id, 3*time.Second)
			})
			t.Run("rejected", func(t *testing.T) {
				withVerifyRelay(t, func(s *textproto.Conn) error {
					return s.PrintfLine("554 private-relay-diagnostic")
				})
				verify(t, http.StatusBadGateway, "Delivery Failed", 3*time.Second)
			})
			t.Run("silent", func(t *testing.T) {
				requestTimeout := 15 * time.Second
				if route.scope == "workspace" {
					requestTimeout = 350 * time.Millisecond
				}
				withVerifyRelay(t, func(s *textproto.Conn) error {
					_, err := s.ReadLine()
					if !errors.Is(err, io.EOF) {
						return errors.New("silent relay did not see the client disconnect")
					}
					return nil
				})
				started := time.Now()
				verify(t, http.StatusBadGateway, "timed out", requestTimeout)
				if elapsed := time.Since(started); elapsed >= 12*time.Second {
					t.Errorf("Verify took %v, want less than 12 seconds", elapsed)
				}
			})
		})
	}

	t.Run("budget exhausted", func(t *testing.T) {
		now := time.Now()
		for range 60 {
			ok, err := queue.AdmitRunEmail(t.Context(), f.redis, f.orgID, now)
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				break
			}
		}
		t.Setenv("STACKWEAVER_RUN_SMTP_HOST", "127.0.0.1:1")
		rec := httptest.NewRecorder()
		f.router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost,
			"/api/v2/notification-configurations/"+(*f.configIDs)[0]+"/actions/verify", nil))
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "60 attempts") {
			t.Errorf("Verify = %d %s, want 429 for the exhausted budget", rec.Code, rec.Body)
		}
	})
}

func withVerifyRelay(t *testing.T, serve func(*textproto.Conn) error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("STACKWEAVER_RUN_SMTP_HOST", listener.Addr().String())
	done := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
			done <- err
			return
		}
		done <- serve(textproto.NewConn(conn))
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Errorf("SMTP fixture: %v", err)
		}
	})
}
