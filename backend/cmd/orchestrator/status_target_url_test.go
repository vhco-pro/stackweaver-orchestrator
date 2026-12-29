// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestBuildTargetURL(t *testing.T) {
	ws := &models.Workspace{ID: "ws-1", Name: "web"}
	ws.Project.ID = uuid.New()
	ws.Project.Organization = models.Organization{ID: uuid.New(), Name: "acme"}

	for _, tc := range []struct{ name, base, app, want string }{
		{"prefers app URL and keeps its mount", "https://api.example.com", " https://app.example.com/stackweaver/ ", "https://app.example.com/stackweaver/app/acme/workspaces/web/runs/run-1"},
		{"falls back to base URL", " https://app.example.com/ ", " ", "https://app.example.com/app/acme/workspaces/web/runs/run-1"},
		{"omits unconfigured URL", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_BASE_URL", tc.base)
			t.Setenv("STACKWEAVER_APP_URL", tc.app)
			if got := buildTargetURL(ws, "run-1"); got != tc.want {
				t.Errorf("buildTargetURL = %q, want %q", got, tc.want)
			}
		})
	}
}
