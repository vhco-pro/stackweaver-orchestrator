// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package ansible

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestCredentialMoveAnswersProjectNotFound(t *testing.T) {
	f := setupConnectionSettings(t)
	created := f.create(t, "ssh", map[string]any{"username": "deploy"})
	credential := f.row(t, created.id)
	destination := models.Project{OrganizationID: f.org, Name: "destination"}
	if err := f.db.Create(&destination).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.db.Unscoped().Delete(&destination).Error; err != nil {
			t.Error(err)
		}
	})
	if removed, err := repository.NewProjectRepository(f.db).Tombstone(destination.ID, f.owner); err != nil || !removed {
		t.Fatalf("deleting destination: %v, %v", removed, err)
	}

	response := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(response)
	h := &CredentialHandler{}
	ok, err := h.writeWhereChecked(ctx, &credential, func(*models.AnsibleCredential) bool { return true },
		func(authorize func(*models.AnsibleCredential) error) error {
			_, err := repository.NewAnsibleCredentialRepository(f.db).UpdateLocked(credential.ID, func(locked *models.AnsibleCredential) error {
				if err := authorize(locked); err != nil {
					return err
				}
				locked.ProjectID = &destination.ID
				return nil
			})
			return err
		})
	if ok && err != nil {
		writeCredentialError(ctx, err)
	}
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "Project not found") {
		t.Errorf("moving the credential: %d %s", response.Code, response.Body)
	}
	stored := f.row(t, created.id)
	if stored.ProjectID == nil || credential.ProjectID == nil || *stored.ProjectID != *credential.ProjectID {
		t.Errorf("the credential moved: got project %v, want %v", stored.ProjectID, credential.ProjectID)
	}
}
