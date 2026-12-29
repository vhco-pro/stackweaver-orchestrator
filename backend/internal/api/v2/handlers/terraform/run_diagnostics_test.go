// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/core/models"
)

func TestPublicPhaseLogIgnoresHistoricalRunnerText(t *testing.T) {
	stamp := time.Now()
	run := &models.Run{
		StartedAt: &stamp, ApplyStartedAt: &stamp, CompletedAt: &stamp, PlanCompletedAt: &stamp,
		Status: models.RunStatusErrored, ErrorMessage: "private legacy provider output",
		PlanOutput: models.PlanOutput{"unknown": "private unknown plan field"},
	}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	writePublicPhaseLog(c, &models.Workspace{ExecutionMode: "agent"}, run, "apply", 0, 0)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "private, no-store" ||
		bytes.Contains(recorder.Body.Bytes(), []byte("private legacy provider output")) ||
		bytes.Contains(recorder.Body.Bytes(), []byte("private unknown plan field")) ||
		!bytes.Contains(recorder.Body.Bytes(), []byte("Execution failed.")) {
		t.Fatalf("unexpected ordinary log response: %s", recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(recorder)
	writePublicPhaseLog(c, &models.Workspace{ExecutionMode: "agent"}, run, "apply", len("\x02OpenTofu apply started.\nProtected plan delivery\n\n"), 9)
	if recorder.Body.String() != "Execution" {
		t.Fatalf("unexpected offset and limit behavior: %q", recorder.Body.String())
	}
}

// A client that reads only the log, as the CLI does, gets the reason the server wrote itself. What the
// executor reported stays private.
func TestPublicPhaseLogGivesTheServersOwnReason(t *testing.T) {
	stamp := time.Now()
	for _, tc := range []struct {
		name, want string
		run        models.Run
	}{
		{"unreadable stored data", apierror.UnreadableStateDetail, models.Run{StatusDetail: apierror.UnreadableStateDetail, ErrorMessage: "private executor text"}},
		{"missing stored object", "The saved plan is missing. " + apierror.RestoreObject, models.Run{StatusDetail: "The saved plan is missing. " + apierror.RestoreObject, ErrorMessage: "private executor text"}},
		{"changed repository link", models.RunErrorCaptureLinkChanged, models.Run{ErrorMessage: models.RunErrorCaptureLinkChanged}},
		{"another status detail", "Private diagnostics", models.Run{StatusDetail: "private detail", ErrorMessage: "private executor text"}},
	} {
		for _, phase := range []string{"plan", "apply"} {
			run := tc.run
			run.Status, run.StartedAt, run.ApplyStartedAt, run.CompletedAt = models.RunStatusErrored, &stamp, &stamp, &stamp
			body := string(publicPhaseLog(&run, phase))
			if !strings.Contains(body, "Execution failed. ") || !strings.Contains(body, tc.want) ||
				strings.Contains(body, "private executor text") || strings.Contains(body, "private detail") {
				t.Errorf("%s, %s log = %q, want the reason %q and nothing private", tc.name, phase, body, tc.want)
			}
		}
	}
}
