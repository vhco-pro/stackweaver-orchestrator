// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A hosted launcher that does not declare job-token is refused before anything is stored: the
// handler holds no repository, so a registration that went on would fail differently (#1276, D4,
// AC-05). The customer path, which reads the pool first, is covered by
// TestLauncherJobToken_RegistrationWithoutTheCapabilityIsRefused.
func TestRegisterHosted_RefusesALauncherWithoutJobTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &RunnerAgentHandler{}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("token_kind", models.APIKeyKindHosted)
		c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindHosted, Scopes: models.StringArray{apikey.ScopeHostedRegister}})
		c.Next()
	})
	r.POST("/api/v2/runner/register", h.Register)
	body, err := json.Marshal(map[string]any{"name": "old-hosted", "hosted": true, "engines": []string{"tofu"}, "capabilities": []string{runnercontract.CapabilityWorkItems}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(rec, req)
	if code, _ := runnercontract.DecodeError(rec.Body.Bytes()); rec.Code != http.StatusUnprocessableEntity || code != runnercontract.ErrorCodeLauncherUpgradeRequired {
		t.Errorf("register = %d %s, want 422 %s", rec.Code, rec.Body.String(), runnercontract.ErrorCodeLauncherUpgradeRequired)
	}
}
