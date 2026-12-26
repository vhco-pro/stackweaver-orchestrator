// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Unit tests for applyProjectSettings - the tfe_project_settings mapping (default execution mode +
// default agent pool + setting-overwrites) onto a Project. Covers the branches that do not touch the
// agent-pool repository (validation, mode transitions, overwrite clearing, and the agent-requires-pool
// rule). The pool-lookup branch is exercised end-to-end by the runtime harness.

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

func strPtr(s string) *string { return &s }
func bPtr(b bool) *bool       { return &b }

func TestApplyProjectSettings(t *testing.T) {
	h := &ProjectHandlerV2{} // agentPoolRepo unused by these cases (no default-agent-pool-id set)

	t.Run("invalid execution mode is rejected", func(t *testing.T) {
		p := &models.Project{DefaultExecutionMode: "remote"}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{DefaultExecutionMode: strPtr("bogus")}); ok {
			t.Fatal("expected invalid mode to be rejected")
		}
	})

	t.Run("agent mode without a pool is rejected", func(t *testing.T) {
		p := &models.Project{DefaultExecutionMode: "remote"}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{DefaultExecutionMode: strPtr("agent")}); ok {
			t.Fatal("expected agent mode without a pool to be rejected")
		}
	})

	t.Run("local mode clears any stale pool", func(t *testing.T) {
		id := models.Project{}.ID // zero uuid, only need a non-nil pointer
		p := &models.Project{DefaultExecutionMode: "agent", DefaultAgentPoolID: &id}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{DefaultExecutionMode: strPtr("local")}); !ok {
			t.Fatal("local mode should be accepted")
		}
		if p.DefaultExecutionMode != "local" || p.DefaultAgentPoolID != nil {
			t.Fatalf("expected local + nil pool, got %s / %v", p.DefaultExecutionMode, p.DefaultAgentPoolID)
		}
	})

	t.Run("explicit mode marks the project as overwriting", func(t *testing.T) {
		p := &models.Project{DefaultExecutionMode: "remote"}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{DefaultExecutionMode: strPtr("local")}); !ok {
			t.Fatal("local mode should be accepted")
		}
		if !p.SettingsOverwritten {
			t.Fatal("SettingsOverwritten should be true after an explicit mode is set")
		}
	})

	t.Run("setting-overwrites execution-mode=false reverts to remote and clears overwrite", func(t *testing.T) {
		id := models.Project{}.ID
		p := &models.Project{DefaultExecutionMode: "agent", DefaultAgentPoolID: &id, SettingsOverwritten: true}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{
			SettingOverwrites: &projectSettingOverwritesReq{DefaultExecutionMode: bPtr(false)},
		}); !ok {
			t.Fatal("clearing execution-mode overwrite should be accepted")
		}
		if p.DefaultExecutionMode != "remote" || p.DefaultAgentPoolID != nil || p.SettingsOverwritten {
			t.Fatalf("expected remote + nil pool + not-overwritten, got %s / %v / %v", p.DefaultExecutionMode, p.DefaultAgentPoolID, p.SettingsOverwritten)
		}
	})

	t.Run("remote mode is a no-op-safe default", func(t *testing.T) {
		p := &models.Project{DefaultExecutionMode: "remote"}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{DefaultExecutionMode: strPtr("remote")}); !ok {
			t.Fatal("remote mode should be accepted")
		}
		if p.DefaultExecutionMode != "remote" {
			t.Fatalf("expected remote, got %s", p.DefaultExecutionMode)
		}
	})
}

// TestApplyProjectRunDefaults covers the project's level of the level rule (#933, D0): the OpenTofu
// version and the run timeout a workspace or job template inherits. The version does not mark the
// project as overwriting the execution settings.
func TestApplyProjectRunDefaults(t *testing.T) {
	h := &ProjectHandlerV2{}
	intPtr := func(i int) *int { return &i }

	t.Run("the version is stored", func(t *testing.T) {
		p := &models.Project{DefaultExecutionMode: "remote"}
		if msg, ok := h.applyProjectSettings(p, projectSettingsAttrs{TofuVersion: strPtr(" 1.9.0 ")}); !ok {
			t.Fatalf("rejected: %s", msg)
		}
		if p.TofuVersion != "1.9.0" {
			t.Fatalf("got version %q", p.TofuVersion)
		}
		if p.SettingsOverwritten {
			t.Fatal("run defaults must not mark the execution settings as overwritten")
		}
	})

	t.Run("an empty version resets to inherit", func(t *testing.T) {
		p := &models.Project{TofuVersion: "1.9.0"}
		if _, ok := h.applyProjectSettings(p, projectSettingsAttrs{TofuVersion: strPtr("")}); !ok {
			t.Fatal("reset rejected")
		}
		if p.TofuVersion != "" {
			t.Fatalf("got version %q, want it cleared", p.TofuVersion)
		}
	})

	for _, c := range []struct {
		name     string
		seconds  *int
		accepted bool
		want     int
	}{
		{"a timeout is stored", intPtr(1200), true, 1200},
		{"zero resets the timeout to inherit", intPtr(0), true, 0},
		{"an absent timeout changes nothing", nil, true, 600},
		{"a negative timeout is rejected", intPtr(-1), false, 600},
		{"a timeout above the maximum is rejected", intPtr(settings.DefaultRunTimeoutMaxSeconds + 1), false, 600},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(settings.EnvRunTimeoutMax, "")
			p := &models.Project{RunTimeout: 600}
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			if ok := applyRunTimeout(ctx, "Invalid Project Settings", &p.RunTimeout, c.seconds); ok != c.accepted || p.RunTimeout != c.want {
				t.Errorf("accepted = %t with %d stored, want %t with %d", ok, p.RunTimeout, c.accepted, c.want)
			}
			if !c.accepted && rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("the refusal is %d, want 422", rec.Code)
			}
		})
	}

	t.Run("the response carries both attributes", func(t *testing.T) {
		res := formatProjectResponse(&models.Project{TofuVersion: "1.9.0", RunTimeout: 1200}, "acme")
		if res.Attributes.TofuVersion != "1.9.0" || res.Attributes.RunTimeout != 1200 {
			t.Fatalf("got %+v", res.Attributes)
		}
	})
}
