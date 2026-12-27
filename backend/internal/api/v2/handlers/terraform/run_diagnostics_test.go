// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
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
