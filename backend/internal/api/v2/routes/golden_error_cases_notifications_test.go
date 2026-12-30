// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
)

const verifyNotificationRoute = "POST /api/v2/notification-configurations/:id/actions/verify"

var goldenRunEmailBudgetTime = time.Date(2026, 12, 1, 0, 59, 59, 0, time.UTC)

func prepareRunEmailVerify(t *testing.T, w *writeRun) *http.Request {
	t.Helper()
	return createRunEmailVerifyRequest(t, w, w.path("/api/v2/workspaces/:id/notification-configurations"))
}

func createRunEmailVerifyRequest(t *testing.T, w *writeRun, createPath string) *http.Request {
	t.Helper()
	created := w.mustSend(t, w.jsonRequest(t, http.MethodPost, createPath,
		document("notification-configurations", map[string]any{
			"name":             "platform-on-call",
			"destination-type": "email",
			"email-addresses":  []string{"platform-on-call@example.com"},
			"enabled":          true,
			"triggers":         []string{"run:errored"},
		})))
	return w.jsonRequest(t, http.MethodPost, "/api/v2/notification-configurations/"+dataID(t, created)+"/actions/verify", nil)
}

func init() {
	registerErrorCases(
		errorCase{
			route:   verifyNotificationRoute,
			name:    "smtp-relay-not-configured",
			summary: "The installation has no SMTP relay address for run email.",
			status:  http.StatusBadGateway,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				t.Setenv("STACKWEAVER_RUN_SMTP_HOST", "")
				return prepareRunEmailVerify(t, w)
			},
		},
		errorCase{
			route:   verifyNotificationRoute,
			name:    "run-email-budget-exhausted",
			summary: "The organization has used its hourly run email allowance.",
			status:  http.StatusTooManyRequests,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				// An exhausted budget is checked before connecting to the relay.
				t.Setenv("STACKWEAVER_RUN_SMTP_HOST", "127.0.0.1:1")
				t.Setenv("STACKWEAVER_RUN_SMTP_FROM", "stackweaver@example.com")
				t.Setenv("STACKWEAVER_RUN_SMTP_TLS", "false")
				t.Setenv("STACKWEAVER_RUN_SMTP_USER", "")
				t.Setenv("STACKWEAVER_RUN_SMTP_PASSWORD", "")
				// Give this case an organization whose budget cannot affect the success case.
				const name = "golden-email-budget"
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, "/api/v2/organizations",
					document("organizations", map[string]any{"name": name, "email": "platform-team@example.com"})))
				project := w.mustSend(t, w.jsonRequest(t, http.MethodPost, "/api/v2/organizations/"+name+"/projects",
					document("projects", map[string]any{"name": "Email budget"})))
				req := createRunEmailVerifyRequest(t, w, "/api/v2/projects/"+dataID(t, project)+"/notification-configurations")
				org, err := repository.NewOrganizationRepository(w.db).GetByName(name)
				if err != nil {
					t.Fatal(err)
				}
				q, err := queue.NewRedisQueueFromEnv()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = q.Close() })
				for range 60 {
					ok, err := queue.AdmitRunEmail(t.Context(), q.Client(), org.ID, goldenRunEmailBudgetTime)
					if err != nil {
						t.Fatal(err)
					}
					if !ok {
						break
					}
				}
				return req
			},
		},
	)
}
