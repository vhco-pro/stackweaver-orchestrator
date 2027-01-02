// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A drift check has no caller to refuse, so one that inherits an identity binding its pool does not
// offer ends at once with the reason instead of waiting for a launcher.
func TestDriftCheckEndsWhenThePoolDoesNotOfferTheBinding(t *testing.T) {
	db := testschema.Throwaway(t, "drift_binding_", &gorm.Config{})
	create := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	org := models.Organization{Name: "drift"}
	create(&org)
	offering := models.AgentPool{OrganizationID: org.ID, Name: "offering", OrganizationScoped: true}
	create(&offering)
	other := models.AgentPool{OrganizationID: org.ID, Name: "other", OrganizationScoped: true}
	create(&other)
	binding := models.IdentityBinding{
		OrganizationID: org.ID, AgentPoolID: offering.ID, Name: "deploy",
		Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "sw-deploy",
	}
	create(&binding)
	project := models.Project{OrganizationID: org.ID, Name: "drift", IdentityBindingID: &binding.ID}
	create(&project)
	due := time.Now().Add(-time.Minute)
	for _, pool := range []*models.AgentPool{&offering, &other} {
		ws := models.Workspace{
			ProjectID: project.ID, Name: pool.Name, ExecutionMode: "agent", AgentPoolID: &pool.ID,
			DriftDetectionEnabled: true, DriftDetectionSchedule: "0 0 * * *", NextDriftCheckAt: &due,
		}
		create(&ws)
		create(&models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded})
	}

	NewDriftDetectionService(repository.NewWorkspaceRepository(db), repository.NewRunRepository(db),
		repository.NewConfigurationVersionRepository(db)).processDueDriftChecks()

	var runs []models.Run
	if err := db.Preload("Workspace").Find(&runs).Error; err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("drift checks = %d, want 2", len(runs))
	}
	for _, run := range runs {
		want, reason := models.RunStatusPending, ""
		if run.Workspace.Name == other.Name {
			want, reason = models.RunStatusErrored, `"deploy"`
		}
		if run.Status != want || !strings.Contains(run.ErrorMessage, reason) {
			t.Errorf("drift check on pool %s = %s %q, want %s naming %s", run.Workspace.Name, run.Status, run.ErrorMessage, want, reason)
		}
	}
}
