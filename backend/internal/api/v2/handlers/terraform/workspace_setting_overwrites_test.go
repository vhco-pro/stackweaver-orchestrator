// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestExecutionOverwriteFromRequest pins how one create or update request sets the workspace's
// setting-overwrites flag, as go-tfe and terraform-provider-tfe send it: an explicit
// setting-overwrites object decides (either key true overwrites, both false inherits), and without
// one an explicit execution-mode or agent-pool-id overwrites, as TFE treats an explicit value.
func TestExecutionOverwriteFromRequest(t *testing.T) {
	yes, no := true, false
	pool := "apool-1"
	empty := ""
	tests := []struct {
		name        string
		overwrites  *WorkspaceSettingOverwritesRequest
		mode        string
		poolID      *string
		wantValue   bool
		wantDecided bool
	}{
		{"tfe_workspace create without execution settings: both false", &WorkspaceSettingOverwritesRequest{ExecutionMode: &no, AgentPool: &no}, "", nil, false, true},
		{"tfe_workspace create with execution_mode remote: both true", &WorkspaceSettingOverwritesRequest{ExecutionMode: &yes, AgentPool: &yes}, "remote", nil, true, true},
		{"tfe_workspace_settings revert: false wins over nothing", &WorkspaceSettingOverwritesRequest{ExecutionMode: &no, AgentPool: &no}, "", nil, false, true},
		{"explicit false wins over a sent mode", &WorkspaceSettingOverwritesRequest{ExecutionMode: &no, AgentPool: &no}, "agent", &pool, false, true},
		{"tfe_workspace update of agent_pool_id: agent-pool true alone", &WorkspaceSettingOverwritesRequest{AgentPool: &yes}, "", &pool, true, true},
		{"tfe_workspace update of execution_mode: execution-mode true alone", &WorkspaceSettingOverwritesRequest{ExecutionMode: &yes}, "local", nil, true, true},
		{"no object, explicit mode: implicit overwrite", nil, "remote", nil, true, true},
		{"no object, explicit pool: implicit overwrite", nil, "", &pool, true, true},
		{"no object, explicit empty pool: implicit overwrite", nil, "", &empty, true, true},
		{"empty object, explicit mode: implicit overwrite", &WorkspaceSettingOverwritesRequest{}, "agent", &pool, true, true},
		{"nothing sent: flag untouched", nil, "", nil, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			value, decided := executionOverwrite(tt.overwrites, tt.mode, tt.poolID)
			if value != tt.wantValue || decided != tt.wantDecided {
				t.Errorf("executionOverwrite = (%v, %v), want (%v, %v)", value, decided, tt.wantValue, tt.wantDecided)
			}
		})
	}
}

// TestApplyExecutionOverwrite checks that a workspace told not to overwrite drops its own mode and
// pool, as a project does (handlers/projects.go), so the stored row and the response agree with
// what runs resolve, and that an overwritten workspace keeps them.
func TestApplyExecutionOverwrite(t *testing.T) {
	pool := uuid.New()

	inherit := &models.Workspace{ExecutionMode: "agent", AgentPoolID: &pool}
	applyExecutionOverwrite(inherit, false)
	if inherit.ExecutionOverwritten == nil || *inherit.ExecutionOverwritten {
		t.Fatalf("flag = %v, want stored false", inherit.ExecutionOverwritten)
	}
	if inherit.ExecutionMode != "remote" || inherit.AgentPoolID != nil {
		t.Errorf("inheriting workspace kept {%q, %v}, want {remote, nil}", inherit.ExecutionMode, inherit.AgentPoolID)
	}

	own := &models.Workspace{ExecutionMode: "agent", AgentPoolID: &pool}
	applyExecutionOverwrite(own, true)
	if own.ExecutionOverwritten == nil || !*own.ExecutionOverwritten {
		t.Fatalf("flag = %v, want stored true", own.ExecutionOverwritten)
	}
	if own.ExecutionMode != "agent" || own.AgentPoolID == nil || *own.AgentPoolID != pool {
		t.Errorf("overwritten workspace = {%q, %v}, want {agent, %s}", own.ExecutionMode, own.AgentPoolID, pool)
	}
}

// TestWorkspaceResponseSettingOverwrites checks the response reports the stored flag for both keys,
// so tfe_workspace_settings reads back what it wrote: an overwritten remote workspace reports true,
// which the response used to report as false because it derived the flag from the mode.
func TestWorkspaceResponseSettingOverwrites(t *testing.T) {
	yes, no := true, false
	pool := uuid.New()
	tests := []struct {
		name string
		ws   models.Workspace
		want bool
	}{
		{"overwritten remote", models.Workspace{ExecutionMode: "remote", ExecutionOverwritten: &yes}, true},
		{"overwritten agent", models.Workspace{ExecutionMode: "agent", AgentPoolID: &pool, ExecutionOverwritten: &yes}, true},
		{"not overwritten", models.Workspace{ExecutionMode: "remote", ExecutionOverwritten: &no}, false},
		{"no stored flag, remote", models.Workspace{ExecutionMode: "remote"}, false},
		{"no stored flag, local", models.Workspace{ExecutionMode: "local"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.ws.ID = "ws-" + uuid.NewString()[:8]
			attrs := formatWorkspaceResponse(&tt.ws).Attributes
			got := attrs.SettingOverwrites
			if got.ExecutionMode != tt.want || got.AgentPool != tt.want {
				t.Errorf("setting-overwrites = %+v, want both %v", got, tt.want)
			}
			// The extension the frontend detects the behaviour by is always present.
			if attrs.ExecutionOverwritten == nil || *attrs.ExecutionOverwritten != tt.want {
				t.Errorf("execution-overwritten = %v, want %v", attrs.ExecutionOverwritten, tt.want)
			}
		})
	}
}

// TestRecordExecutionChanges checks the activity entry records what an update stores, not what it
// requested: an inherit write that sent agent mode and a pool logs no change from a remote workspace,
// and one that resets an agent workspace logs the reset.
func TestRecordExecutionChanges(t *testing.T) {
	pool := uuid.New()

	fromRemote := map[string]interface{}{"execution_mode": "agent", "agent_pool_id": pool.String()}
	ws := &models.Workspace{ExecutionMode: "remote"}
	recordExecutionChanges(fromRemote, workspaceTarget{mode: "remote"}, ws)
	if _, ok := fromRemote["execution_mode"]; ok {
		t.Errorf("logged execution_mode %v for a workspace that stayed remote", fromRemote["execution_mode"])
	}
	if _, ok := fromRemote["agent_pool_id"]; ok {
		t.Errorf("logged agent_pool_id %v for a workspace that kept no pool", fromRemote["agent_pool_id"])
	}

	fromAgent := map[string]interface{}{}
	recordExecutionChanges(fromAgent, workspaceTarget{mode: "agent", pool: &pool}, ws)
	if fromAgent["execution_mode"] != "remote" {
		t.Errorf("execution_mode change = %v, want remote", fromAgent["execution_mode"])
	}
	if v, ok := fromAgent["agent_pool_id"]; !ok || v != nil {
		t.Errorf("agent_pool_id change = %v (present %v), want nil", v, ok)
	}
}
