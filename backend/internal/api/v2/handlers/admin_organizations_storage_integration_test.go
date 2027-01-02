// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
)

func TestAdminOrganizationsShowsPendingStorageSizing(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is unset")
	}
	db, err := dbtest.Open(t, dsn, nil)
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))

	name := "pending-storage-" + uuid.NewString()
	admin := models.User{ZitadelSubject: name, Email: name + "@test.local", PlatformAdmin: true}
	require.NoError(t, db.Create(&admin).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&admin).Error) })
	org := models.Organization{Name: name}
	require.NoError(t, db.Create(&org).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&org).Error) })
	project := models.Project{OrganizationID: org.ID, Name: "default"}
	require.NoError(t, db.Create(&project).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&project).Error) })
	workspace := models.Workspace{ProjectID: project.ID, Name: "example"}
	require.NoError(t, db.Create(&workspace).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&workspace).Error) })
	version := models.ConfigurationVersion{WorkspaceID: workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	require.NoError(t, db.Create(&version).Error)
	t.Cleanup(func() { require.NoError(t, db.Delete(&version).Error) })

	_, err = repository.MeasureOrganizationStorage(t.Context(), db, org.ID)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationStorageSnapshot{}).Error)
	})

	users := repository.NewUserRepository(db)
	handler := NewAdminOrganizationsHandlerV2(db, platformadmin.NewService(users, auth.NewService(users), nil, platformadmin.Config{}))
	router := storedAsSentRouter()
	router.GET("/api/v2/admin/organizations", handler.List)
	code, body := storedAsSentCall(t, router, http.MethodGet, "/api/v2/admin/organizations?q%5Bname%5D="+name, admin.ID, "")
	require.Equal(t, http.StatusOK, code, "%s", body)
	var directory struct {
		Data []struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &directory))
	require.Len(t, directory.Data, 1)
	require.Equal(t, float64(0), directory.Data[0].Attributes["storage-total-bytes"])
	require.Equal(t, true, directory.Data[0].Attributes["storage-incomplete"])
}
