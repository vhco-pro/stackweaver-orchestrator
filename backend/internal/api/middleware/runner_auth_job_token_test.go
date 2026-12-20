// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// guarded serves one route behind guard, with the identity RunnerAuth would have set: a calling
// runner declaring capabilities, and a job principal when job is true.
func guarded(t *testing.T, guard gin.HandlerFunc, capabilities []string, job bool) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(CallingRunnerKey, &models.Runner{ID: uuid.New(), Capabilities: models.RunnerLabels(capabilities)})
		if job {
			c.Set(JobPrincipalKey, apikey.JobPrincipal{JobID: "run-1"})
		}
		c.Next()
	})
	r.POST("/route", guard, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/route", nil))
	return rec
}

func errorCodeOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var doc struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Errors) == 0 {
		return ""
	}
	return doc.Errors[0].Code
}

// A runner registered without job-token is refused on heartbeat, start and token, so it starts no
// claim and obtains no job principal (#1276, D4, AC-05).
func TestRequireJobTokenLauncher(t *testing.T) {
	refused := guarded(t, RequireJobTokenLauncher(), nil, false)
	if refused.Code != http.StatusForbidden || errorCodeOf(t, refused) != runnercontract.ErrorCodeLauncherUpgradeRequired {
		t.Errorf("a launcher without job-token = %d %s, want 403 %s", refused.Code, refused.Body.String(), runnercontract.ErrorCodeLauncherUpgradeRequired)
	}
	allowed := guarded(t, RequireJobTokenLauncher(), []string{runnercontract.CapabilityJobToken}, false)
	if allowed.Code != http.StatusNoContent {
		t.Errorf("a launcher with job-token = %d %s, want it through", allowed.Code, allowed.Body.String())
	}
}

// Every job-data route refuses a launcher token, whatever the launcher declared; only a job
// principal reaches job data (#1276, D4, AC-05).
func TestJobDataRefusesEveryLauncherToken(t *testing.T) {
	for name, capabilities := range map[string][]string{
		"without job-token": nil,
		"with job-token":    {runnercontract.CapabilityJobToken},
	} {
		if rec := guarded(t, JobData(), capabilities, false); rec.Code != http.StatusForbidden {
			t.Errorf("a launcher token %s = %d %s, want 403", name, rec.Code, rec.Body.String())
		}
	}
	if rec := guarded(t, JobData(), nil, true); rec.Code != http.StatusNoContent {
		t.Errorf("a job token = %d %s, want it through", rec.Code, rec.Body.String())
	}
}
