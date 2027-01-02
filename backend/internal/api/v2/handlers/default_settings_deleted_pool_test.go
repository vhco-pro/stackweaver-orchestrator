// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// Deleting an agent pool clears it as an organization's or a project's default and leaves the
// execution mode at agent. A save that does not touch those settings must still work, and one that
// does must still name a pool.
func TestDefaultSettings_DeletedPoolBlocksOnlyItsOwnSettings(t *testing.T) {
	agent, no := "agent", false
	t.Run("organization", func(t *testing.T) {
		org := &models.Organization{DefaultExecutionMode: agent}
		h := &OrganizationHandlerV2{}
		if detail, ok := h.applyOrgDefaultSettings(org, nil, nil); !ok {
			t.Errorf("an unrelated save is refused: %s", detail)
		}
		if _, ok := h.applyOrgDefaultSettings(org, nil, &orgRelationships{}); !ok {
			t.Error("a save with other relationships is refused")
		}
		if _, ok := h.applyOrgDefaultSettings(org, &agent, nil); ok {
			t.Error("agent mode without a pool is accepted")
		}
	})
	t.Run("project", func(t *testing.T) {
		project := &models.Project{DefaultExecutionMode: agent, SettingsOverwritten: true}
		h := &ProjectHandlerV2{}
		if detail, ok := h.applyProjectSettings(project, projectSettingsAttrs{}); !ok {
			t.Errorf("an unrelated save is refused: %s", detail)
		}
		if _, ok := h.applyProjectSettings(project, projectSettingsAttrs{DefaultExecutionMode: &agent}); ok {
			t.Error("agent mode without a pool is accepted")
		}
		overwrites := projectSettingsAttrs{SettingOverwrites: &projectSettingOverwritesReq{DefaultAgentPool: &no}}
		if _, ok := h.applyProjectSettings(project, overwrites); ok {
			t.Error("clearing the pool in agent mode is accepted")
		}
	})
}
