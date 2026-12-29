// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
)

// A run queued through the API takes its source from how the caller signed in: a browser is the
// UI, a token is the API (backend-for-frontend-session-plan.md, AC9), with or without a
// configuration version. The source is stored with the run, so every reader sees the same one.
func TestRunCreateSource_FollowsTheAuthMethod(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for method, want := range map[string]string{
		"session": models.RunSourceUI,
		"api_key": models.RunSourceAPI,
		"":        models.RunSourceAPI,
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		if method != "" {
			c.Set("auth_method", method)
		}
		if got := runCreateSource(c); got != want {
			t.Errorf("auth_method %q: source = %q, want %q", method, got, want)
		}
	}
}

// The run resource reports the stored source whoever reads it, and derives one for a run stored
// before the source was: tfe-configuration-version with a configuration version, else tfe-api.
func TestFormatRunResponse_ReportsTheStoredSource(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cv := "cv-source-test"
	cases := []struct {
		name string
		run  models.Run
		want string
	}{
		{"stored ui", models.Run{Source: models.RunSourceUI}, models.RunSourceUI},
		{"stored api with a configuration version", models.Run{Source: models.RunSourceAPI, ConfigurationVersionID: &cv}, models.RunSourceAPI},
		{"stored vcs", models.Run{Source: models.RunSourceConfigurationVersion, ConfigurationVersionID: &cv}, models.RunSourceConfigurationVersion},
		{"legacy with a configuration version", models.Run{ConfigurationVersionID: &cv}, models.RunSourceConfigurationVersion},
		{"legacy without", models.Run{}, models.RunSourceAPI},
	}
	for _, tc := range cases {
		for _, method := range []string{"session", "api_key"} {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Set("auth_method", method)
			run := tc.run
			run.ID, run.WorkspaceID, run.Status, run.CreatedAt = "run-source-test", "ws-source-test", models.RunStatusPending, time.Now()
			if got := formatRunResponse(&run, c, nil, nil, nil).Attributes.Source; got != tc.want {
				t.Errorf("%s read by %s: source = %q, want %q", tc.name, method, got, tc.want)
			}
		}
	}
}
