// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostedPoolPatch_ChangesNothing(t *testing.T) {
	f := setupAdminOrganizationSettingsFixture(t)
	hosted := models.NewHostedPool(f.orgA.ID)
	hosted.MaxConcurrentJobs = new(3)
	hosted.PlacementGroup = "blue"
	seedAdminOrganizationSettingRow(t, f.db, hosted)

	seedAdminOrganizationSettingRow(t, f.db, &models.OrganizationMember{
		ID: uuid.New(), OrganizationID: f.orgA.ID, UserID: f.admin.ID,
	})
	owners, err := repository.NewTeamRepository(f.db).GetByName(f.orgA.ID, "owners")
	require.NoError(t, err)
	seedAdminOrganizationSettingRow(t, f.db, &models.TeamMember{
		ID: uuid.New(), TeamID: owners.ID, UserID: f.admin.ID,
	})
	// The administrator still does not belong to orgB. Use its pools to check the wall.
	foreignHosted := models.NewHostedPool(f.orgB.ID)
	seedAdminOrganizationSettingRow(t, f.db, foreignHosted)
	foreignCustomer := &models.AgentPool{OrganizationID: f.orgB.ID, Name: "customer"}
	seedAdminOrganizationSettingRow(t, f.db, foreignCustomer)
	_, readOnly, err := f.keys.CreateAPIKey(f.owner.ID, "pool-patch-read", []string{"org:" + f.orgA.ID.String() + ":read"}, nil)
	require.NoError(t, err)

	patchBody := func(attrs string) string {
		return `{"data":{"type":"agent-pools","attributes":` + attrs + `}}`
	}
	callers := []struct {
		name, token, cookie string
		pool, customer      *models.AgentPool
		wallStatus          int
	}{
		{name: "administrator session", cookie: adminOrganizationSession(t, f.db, f.admin), pool: hosted},
		{name: "administrator token", token: f.tokens["admin"]["platform"], pool: hosted},
		{name: "owner session", cookie: adminOrganizationSession(t, f.db, f.owner), pool: hosted},
		{name: "non-member administrator token", token: f.tokens["admin"]["platform"], pool: foreignHosted, customer: foreignCustomer, wallStatus: http.StatusNotFound},
		{name: "read-only organization key", token: readOnly, pool: hosted, customer: f.pool, wallStatus: http.StatusForbidden},
	}
	cases := []struct {
		name, body string
		status     int
	}{
		{"limit", patchBody(`{"max-concurrent-jobs":5}`), http.StatusNotFound},
		{"group", patchBody(`{"placement-group":"green"}`), http.StatusNotFound},
		{"name", patchBody(`{"name":"renamed"}`), http.StatusNotFound},
		{"empty body", "", http.StatusBadRequest},
		{"malformed body", "{", http.StatusBadRequest},
	}
	const poolsPath = "/api/v2/agent-pools/"
	pools := repository.NewAgentPoolRepository(f.db)
	starting := make(map[uuid.UUID]*models.AgentPool)
	for _, pool := range []*models.AgentPool{hosted, foreignHosted} {
		starting[pool.ID], err = pools.GetByID(pool.ID, false)
		require.NoError(t, err)
	}
	for _, caller := range callers {
		for _, tc := range cases {
			t.Run(caller.name+"/"+tc.name, func(t *testing.T) {
				want := tc.status
				var wallBody string
				if caller.wallStatus != 0 {
					customer := f.do(http.MethodPatch, poolsPath+caller.customer.ID.String(), caller.token, tc.body)
					require.Equal(t, caller.wallStatus, customer.Code, "%s", customer.Body.String())
					want = customer.Code
					wallBody = customer.Body.String()
				}
				rec := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPatch,
					poolsPath+caller.pool.ID.String(), caller.token, caller.cookie, tc.body)
				assert.Equal(t, want, rec.Code, "%s", rec.Body.String())
				if wallBody != "" {
					assert.JSONEq(t, wallBody, rec.Body.String())
				} else if want == http.StatusNotFound {
					assert.Contains(t, rec.Body.String(), "Agent pool not found")
				}
				got, err := pools.GetByID(caller.pool.ID, false)
				require.NoError(t, err)
				assert.Equal(t, starting[caller.pool.ID], got)
			})
		}
	}
	owner := callers[2].cookie
	for _, path := range []struct {
		id   uuid.UUID
		want int
	}{
		{uuid.New(), http.StatusNotFound},
		{f.pool.ID, http.StatusUnprocessableEntity},
	} {
		rec := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPatch,
			poolsPath+path.id.String(), "", owner, patchBody(`{"max-concurrent-jobs":5,"placement-group":"green"}`))
		assert.Equal(t, path.want, rec.Code, "%s", rec.Body.String())
	}
	rec := performAdminOrganizationRequest(t.Context(), f.router, http.MethodPatch, poolsPath+f.pool.ID.String(),
		"", owner, patchBody(`{"keep-failed-jobs-for":3600,"memory-limit":"2Gi","limits-required":true}`))
	require.Equal(t, http.StatusOK, rec.Code, "%s", rec.Body.String())
	got, err := pools.GetByID(f.pool.ID, false)
	require.NoError(t, err)
	assert.Equal(t, 3600, got.KeepFailedJobsFor)
	assert.Equal(t, "2Gi", got.MemoryLimit)
	assert.True(t, got.LimitsRequired)
}
