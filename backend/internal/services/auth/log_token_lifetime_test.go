// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/logtoken"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

type logTokenAPIKeyMock struct {
	key *models.APIKey
}

func (m *logTokenAPIKeyMock) VerifyAPIKey(string) (*models.APIKey, error) {
	return nil, errors.New("not used")
}

func (m *logTokenAPIKeyMock) UpdateLastUsed(uuid.UUID) error { return nil }

func (m *logTokenAPIKeyMock) IsTeamMember(_, _ uuid.UUID) (bool, error) { return false, nil }

func (m *logTokenAPIKeyMock) ActiveAPIKey(id uuid.UUID) (*models.APIKey, error) {
	if m.key != nil && m.key.ID == id {
		return m.key, nil
	}
	return nil, errors.New("revoked or missing")
}

type logTokenTestRig struct {
	svc     *Service
	router  *gin.Engine
	keys    *logTokenAPIKeyMock
	keyID   uuid.UUID
	now     time.Time
	run     *models.Run
	runErr  error
	lookups int
}

func newLogTokenTestRig(t *testing.T) *logTokenTestRig {
	t.Helper()
	gin.SetMode(gin.TestMode)
	logtoken.SetSecret([]byte("test-secret-key-32-bytes-long!!!"))
	t.Cleanup(func() { logtoken.SetSecret(nil) })

	userID := uuid.New()
	keyID := uuid.New()
	users := &mockUserRepo{
		getByIDFn: func(id uuid.UUID) (*models.User, error) {
			if id == userID {
				return &models.User{ID: userID, Email: "cli@example.com", Name: "CLI"}, nil
			}
			return nil, errors.New("not found")
		},
	}
	keys := &logTokenAPIKeyMock{
		key: &models.APIKey{ID: keyID, UserID: &userID, Kind: models.APIKeyKindUser},
	}
	rig := &logTokenTestRig{
		svc:   NewServiceWithLookups(users),
		keys:  keys,
		keyID: keyID,
		now:   time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
		run:   &models.Run{Status: models.RunStatusApplying},
	}
	rig.svc.SetAPIKeyService(keys)
	rig.svc.now = func() time.Time { return rig.now }
	rig.svc.SetRunLogLookup(func(_ context.Context, runID string) (*models.Run, error) {
		rig.lookups++
		if rig.runErr != nil {
			return nil, rig.runErr
		}
		if runID != "run-long123" {
			return nil, ErrRunNotFound
		}
		return rig.run, nil
	})

	r := gin.New()
	r.Use(rig.svc.AuthenticateMiddleware())
	okHandler := func(c *gin.Context) { c.Status(http.StatusOK) }
	r.GET("/api/v2/runs/:id/logs", okHandler)
	r.GET("/api/v2/runs/:id/logs/plan", okHandler)
	r.GET("/api/v2/runs/:id/logs/apply", okHandler)
	r.GET("/api/v2/runs/:id/logs/plan/:token", okHandler)
	r.GET("/api/v2/runs/:id/logs/apply/:token", okHandler)
	rig.router = r
	return rig
}

func (r *logTokenTestRig) get(target string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	w := httptest.NewRecorder()
	r.router.ServeHTTP(w, req)
	return w
}

// A Terraform or OpenTofu CLI client fetches a log-read-url once and polls it until the run ends.
// The old limit expired the link one hour after it was issued. Now the link works for
// logtoken.Grace from issue, and beyond that while the run is unfinished and for logtoken.Grace
// after it ends.
func TestLogToken_OutlivesOneHourWhileRunIsActive(t *testing.T) {
	rig := newLogTokenTestRig(t)
	tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)

	// 61 minutes after the log link was issued: past the old one-hour limit, run is still unfinished.
	rig.now = rig.now.Add(61 * time.Minute)
	for _, phase := range []string{"plan", "apply"} {
		target := fmt.Sprintf("/api/v2/runs/run-long123/logs/%s/%s?limit=65536&offset=0", phase, tok)
		if w := rig.get(target); w.Code != http.StatusOK {
			t.Errorf("%s log read 61 minutes after issue: status %d, want 200 (body: %s)", phase, w.Code, w.Body.String())
		}
	}
	// Query form works the same way.
	if w := rig.get("/api/v2/runs/run-long123/logs/apply?token=" + tok); w.Code != http.StatusOK {
		t.Errorf("query log read 61 minutes after issue: status %d, want 200", w.Code)
	}

	// Run finishes at 65 minutes after the log link was issued.
	completedAt := rig.now.Add(4 * time.Minute)
	rig.run = &models.Run{Status: models.RunStatusApplied, CompletedAt: &completedAt}

	// Still readable during the grace period after completion.
	rig.now = completedAt.Add(logtoken.Grace - time.Second)
	for _, phase := range []string{"plan", "apply"} {
		target := fmt.Sprintf("/api/v2/runs/run-long123/logs/%s/%s?limit=65536&offset=0", phase, tok)
		if w := rig.get(target); w.Code != http.StatusOK {
			t.Errorf("%s log read within grace after completion: status %d, want 200", phase, w.Code)
		}
	}

	// Refused once the grace period passes.
	rig.now = completedAt.Add(logtoken.Grace + time.Second)
	for _, phase := range []string{"plan", "apply"} {
		target := fmt.Sprintf("/api/v2/runs/run-long123/logs/%s/%s?limit=65536&offset=0", phase, tok)
		if w := rig.get(target); w.Code != http.StatusUnauthorized {
			t.Errorf("%s log read past grace after completion: status %d, want 401", phase, w.Code)
		}
	}
	if w := rig.get("/api/v2/runs/run-long123/logs/apply?token=" + tok); w.Code != http.StatusUnauthorized {
		t.Errorf("query log read past grace after completion: status %d, want 401", w.Code)
	}
}

func TestLogToken_LifecycleBoundaries(t *testing.T) {
	nonFinal := []models.RunStatus{
		models.RunStatusPending,
		models.RunStatusPlanning,
		models.RunStatusPlanned,
		models.RunStatusApplying,
		models.RunStatusPrePlanRunning,
		models.RunStatusPrePlanCompleted,
		models.RunStatusPostPlanRunning,
		models.RunStatusPostPlanCompleted,
		models.RunStatusPreApplyRunning,
		models.RunStatusPreApplyCompleted,
		models.RunStatusPostApplyRunning,
		models.RunStatusPostApplyCompleted,
	}
	final := []models.RunStatus{
		models.RunStatusApplied,
		models.RunStatusPlannedAndFinished,
		models.RunStatusErrored,
		models.RunStatusCancelled,
		models.RunStatusDiscarded,
		models.RunStatusForceCanceled,
	}

	t.Run("every non-final status keeps an older token alive", func(t *testing.T) {
		for _, status := range nonFinal {
			rig := newLogTokenTestRig(t)
			tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
			rig.run = &models.Run{Status: status}
			rig.now = rig.now.Add(2 * time.Hour)
			if w := rig.get("/api/v2/runs/run-long123/logs/plan/" + tok); w.Code != http.StatusOK {
				t.Errorf("status %q at +2h: got %d, want 200", status, w.Code)
			}
		}
	})

	t.Run("every final status ends the token after grace", func(t *testing.T) {
		for _, status := range final {
			rig := newLogTokenTestRig(t)
			tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
			completed := rig.now.Add(30 * time.Second)
			rig.run = &models.Run{Status: status, CompletedAt: &completed}

			rig.now = completed.Add(logtoken.Grace)
			if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusOK {
				t.Errorf("status %q at exact grace boundary: got %d, want 200", status, w.Code)
			}

			rig.now = completed.Add(logtoken.Grace + time.Second)
			if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
				t.Errorf("status %q past grace: got %d, want 401", status, w.Code)
			}
		}
	})

	t.Run("a token minted for an already-finished run works briefly then expires", func(t *testing.T) {
		rig := newLogTokenTestRig(t)
		daysAgo := rig.now.Add(-72 * time.Hour)
		rig.run = &models.Run{Status: models.RunStatusPlannedAndFinished, CompletedAt: &daysAgo}
		tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)

		// Freshly minted URL works immediately without even hitting the run lookup.
		if w := rig.get("/api/v2/runs/run-long123/logs/plan/" + tok); w.Code != http.StatusOK {
			t.Fatalf("fresh URL for finished run: got %d, want 200", w.Code)
		}
		if rig.lookups != 0 {
			t.Errorf("lookups within embedded grace = %d, want 0", rig.lookups)
		}

		// After Grace, it is refused.
		rig.now = rig.now.Add(logtoken.Grace + time.Second)
		if w := rig.get("/api/v2/runs/run-long123/logs/plan/" + tok); w.Code != http.StatusUnauthorized {
			t.Fatalf("URL for finished run past grace: got %d, want 401", w.Code)
		}
	})

	t.Run("revoking the API key still stops the URL while the run is active", func(t *testing.T) {
		rig := newLogTokenTestRig(t)
		tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
		rig.now = rig.now.Add(2 * time.Hour)
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusOK {
			t.Fatalf("before revocation: got %d, want 200", w.Code)
		}

		rig.keys.key = nil
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Fatalf("after revocation: got %d, want 401", w.Code)
		}
	})

	t.Run("wrong run, missing run and unknown status without completed_at fail closed", func(t *testing.T) {
		rig := newLogTokenTestRig(t)
		tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
		rig.now = rig.now.Add(2 * time.Hour)

		// Wrong run ID fails before lookup.
		if w := rig.get("/api/v2/runs/run-other/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("wrong run id: got %d, want 401", w.Code)
		}
		if rig.lookups != 0 {
			t.Errorf("wrong run id triggered %d lookups, want 0", rig.lookups)
		}

		// Missing run fails closed with 401.
		rig.runErr = ErrRunNotFound
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("missing run: got %d, want 401", w.Code)
		}
		rig.runErr = nil

		// Unknown status with no timestamps fails closed.
		rig.run = &models.Run{Status: models.RunStatus("unknown")}
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("unknown status: got %d, want 401", w.Code)
		}
	})
}

func captureAuthServerLog(t *testing.T, fn func()) string {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	defer func() { os.Stdout = stdout; logger.Init(""); _ = out.Close() }()
	os.Stdout = out
	logger.Init("")
	fn()
	written, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(written)
}

func TestLogToken_LookupErrorAnswers503AndLogsWithoutToken(t *testing.T) {
	forms := []struct {
		name string
		url  func(runID, tok string) string
	}{
		{
			name: "path form",
			url:  func(runID, tok string) string { return "/api/v2/runs/" + runID + "/logs/apply/" + tok },
		},
		{
			name: "query form",
			url:  func(runID, tok string) string { return "/api/v2/runs/" + runID + "/logs/apply?token=" + tok },
		},
	}

	for _, form := range forms {
		t.Run(form.name+" answers 503 JSON:API and logs without token on db error", func(t *testing.T) {
			rig := newLogTokenTestRig(t)
			tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
			rig.now = rig.now.Add(2 * time.Hour)
			rig.runErr = context.DeadlineExceeded

			var w *httptest.ResponseRecorder
			logged := captureAuthServerLog(t, func() {
				w = rig.get(form.url("run-long123", tok))
			})
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503 (body: %s)", w.Code, w.Body.String())
			}
			var doc struct {
				Errors []struct {
					Status string `json:"status"`
					Title  string `json:"title"`
					Detail string `json:"detail"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatalf("response body is not JSON: %v (body: %s)", err, w.Body.String())
			}
			if len(doc.Errors) != 1 || doc.Errors[0].Status != "503" || doc.Errors[0].Title != "Service Unavailable" || doc.Errors[0].Detail == "" {
				t.Errorf("unexpected JSON:API error body: %s", w.Body.String())
			}
			if !strings.Contains(logged, "run-long123") || !strings.Contains(logged, "timed out") {
				t.Errorf("server log %q does not record the run lookup error", logged)
			}
			if strings.Contains(logged, tok) {
				t.Errorf("server log leaked the log token: %q", logged)
			}
		})

		t.Run(form.name+" keeps 401 for missing run, wrong run, bad, expired and revoked tokens", func(t *testing.T) {
			rig := newLogTokenTestRig(t)
			tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
			rig.now = rig.now.Add(2 * time.Hour)

			// Missing run (ErrRunNotFound and gorm.ErrRecordNotFound).
			for _, notFound := range []error{ErrRunNotFound, gorm.ErrRecordNotFound} {
				rig.runErr = notFound
				if w := rig.get(form.url("run-long123", tok)); w.Code != http.StatusUnauthorized {
					t.Errorf("missing run (%v): got %d, want 401", notFound, w.Code)
				}
			}
			rig.runErr = nil

			// Wrong run.
			if w := rig.get(form.url("run-other", tok)); w.Code != http.StatusUnauthorized {
				t.Errorf("wrong run: got %d, want 401", w.Code)
			}

			// Bad / tampered token.
			if w := rig.get(form.url("run-long123", tok+"x")); w.Code != http.StatusUnauthorized {
				t.Errorf("tampered token: got %d, want 401", w.Code)
			}

			// Expired token (run finished past grace).
			ended := rig.now.Add(-(logtoken.Grace + time.Second))
			rig.run = &models.Run{Status: models.RunStatusApplied, CompletedAt: &ended}
			if w := rig.get(form.url("run-long123", tok)); w.Code != http.StatusUnauthorized {
				t.Errorf("expired token: got %d, want 401", w.Code)
			}

			// Revoked API key while run is still active.
			rig.run = &models.Run{Status: models.RunStatusApplying}
			rig.keys.key = nil
			if w := rig.get(form.url("run-long123", tok)); w.Code != http.StatusUnauthorized {
				t.Errorf("revoked token: got %d, want 401", w.Code)
			}
		})
	}
}

func TestLogToken_UnknownStatusAndMissingCompletedAtRefused(t *testing.T) {
	t.Run("unknown status with a recent completed_at is refused", func(t *testing.T) {
		rig := newLogTokenTestRig(t)
		tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
		rig.now = rig.now.Add(2 * time.Hour)
		recent := rig.now.Add(-time.Minute)
		rig.run = &models.Run{Status: models.RunStatus("unknown"), CompletedAt: &recent}

		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("path form: got %d, want 401", w.Code)
		}
		if w := rig.get("/api/v2/runs/run-long123/logs/apply?token=" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("query form: got %d, want 401", w.Code)
		}
	})

	t.Run("final run without completed_at and with a recent updated_at is refused past token window", func(t *testing.T) {
		rig := newLogTokenTestRig(t)
		tok := logtoken.MintAt("run-long123", logtoken.Credential{APIKeyID: rig.keyID}, rig.now)
		rig.run = &models.Run{Status: models.RunStatusErrored, CompletedAt: nil, UpdatedAt: rig.now}

		// Within the token's own window: still allowed without run lookup.
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusOK {
			t.Fatalf("within token window: got %d, want 200", w.Code)
		}

		// Past the token's own window, even with a recent updated_at: refused.
		rig.now = rig.now.Add(logtoken.Grace + time.Second)
		rig.run = &models.Run{Status: models.RunStatusErrored, CompletedAt: nil, UpdatedAt: rig.now.Add(-time.Minute)}
		if w := rig.get("/api/v2/runs/run-long123/logs/apply/" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("path form: got %d, want 401", w.Code)
		}
		if w := rig.get("/api/v2/runs/run-long123/logs/apply?token=" + tok); w.Code != http.StatusUnauthorized {
			t.Errorf("query form: got %d, want 401", w.Code)
		}
	})
}
