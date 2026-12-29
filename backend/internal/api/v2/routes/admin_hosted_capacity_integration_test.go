// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/stretchr/testify/require"
)

func TestAdminHostedCapacity_Counts(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	t.Setenv(settings.EnvHostedDefaultMaxConcurrentJobs, "0")

	group := "capacity-" + uuid.NewString()
	poolA := &models.AgentPool{
		ID: uuid.New(), OrganizationID: f.orgA.ID, Kind: models.AgentPoolKindHosted, Name: "hosted",
		MaxConcurrentJobs: new(1), PlacementGroup: group,
	}
	poolB := &models.AgentPool{
		ID: uuid.New(), OrganizationID: f.orgB.ID, Kind: models.AgentPoolKindHosted, Name: "hosted",
		PlacementGroup: group + "-empty",
	}
	seedAdminOrganizationSettingRow(t, f.db, poolA)
	seedAdminOrganizationSettingRow(t, f.db, poolB)
	project := &models.Project{OrganizationID: f.orgA.ID, Name: "capacity"}
	seedAdminOrganizationSettingRow(t, f.db, project)
	launcher := &models.Runner{
		ID: uuid.New(), Kind: models.RunnerKindHosted, Name: group,
		HostedGroup: group, Status: models.RunnerStatusOnline,
	}
	seedAdminOrganizationSettingRow(t, f.db, launcher)
	for i, status := range []models.RunStatus{models.RunStatusPlanning, models.RunStatusPending, models.RunStatusPending} {
		ws := &models.Workspace{ProjectID: project.ID, Name: fmt.Sprintf("capacity-%d", i), ExecutionMode: "remote"}
		seedAdminOrganizationSettingRow(t, f.db, ws)
		run := &models.Run{WorkspaceID: ws.ID, AgentPoolID: &poolA.ID, Status: status, Operation: models.RunOperationPlanOnly}
		if status == models.RunStatusPlanning {
			run.RunnerID = &launcher.ID
		}
		seedAdminOrganizationSettingRow(t, f.db, run)
	}

	admin := f.tokens["admin"]["platform"]
	owner := f.tokens["owner"]["plain"]
	for _, tc := range []struct {
		org  *models.Organization
		want handlers.HostedCapacityAttributes
	}{
		{f.orgA, handlers.HostedCapacityAttributes{
			PoolID: poolA.ID.String(), MaxConcurrentJobs: 1, PlacementGroup: group,
			InFlight: 1, Queued: 2, LaunchersOnline: 1, QueueReason: "hosted_capacity_cap",
		}},
		{f.orgB, handlers.HostedCapacityAttributes{
			PoolID: poolB.ID.String(), PlacementGroup: poolB.PlacementGroup, QueueReason: "no_hosted_capacity_in_group",
		}},
	} {
		t.Run(tc.org.Name, func(t *testing.T) {
			path := "/" + tc.org.Name + "/hosted-capacity"
			memberResponse := f.do(http.MethodGet, "/api/v2/organizations"+path, owner, "")
			require.Equal(t, http.StatusOK, memberResponse.Code, memberResponse.Body.String())
			var doc struct {
				Data jsonapi.Resource[handlers.HostedCapacityAttributes]
			}
			require.NoError(t, json.Unmarshal(memberResponse.Body.Bytes(), &doc))
			require.Equal(t, tc.org.Name, doc.Data.ID)
			require.Equal(t, "hosted-capacities", doc.Data.Type)
			require.Equal(t, tc.want, doc.Data.Attributes)

			adminResponse := f.do(http.MethodGet, adminOrganizationsPath+path, admin, "")
			require.Equal(t, http.StatusOK, adminResponse.Code, adminResponse.Body.String())
			require.JSONEq(t, memberResponse.Body.String(), adminResponse.Body.String())
		})
	}

	t.Run("missing pool", func(t *testing.T) {
		require.NoError(t, f.db.Delete(poolB).Error)
		path := "/" + f.orgB.Name + "/hosted-capacity"
		memberResponse := f.do(http.MethodGet, "/api/v2/organizations"+path, owner, "")
		require.Equal(t, http.StatusNotFound, memberResponse.Code, memberResponse.Body.String())
		adminResponse := f.do(http.MethodGet, adminOrganizationsPath+path, admin, "")
		require.Equal(t, http.StatusNotFound, adminResponse.Code, adminResponse.Body.String())
		require.JSONEq(t, memberResponse.Body.String(), adminResponse.Body.String())
		var count int64
		require.NoError(t, f.db.Model(&models.AgentPool{}).
			Where("organization_id = ?", f.orgB.ID).Count(&count).Error)
		require.Zero(t, count)
	})
}
