// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// A run trigger, a push and a pull request each leave a failed run with the reason in a
// workspace that inherits an identity binding its pool does not offer, and a waiting run where it does.
func TestAutomatedRunsCheckTheIdentityBinding(t *testing.T) {
	db := testschema.Throwaway(t, "run_binding_", &gorm.Config{})
	create := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	org := models.Organization{Name: "binding"}
	create(&org)
	offering := models.AgentPool{OrganizationID: org.ID, Name: "offering", OrganizationScoped: true}
	other := models.AgentPool{OrganizationID: org.ID, Name: "other", OrganizationScoped: true}
	create(&offering, &other)
	binding := models.IdentityBinding{
		OrganizationID: org.ID, AgentPoolID: offering.ID, Name: "deploy",
		Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "sw-deploy",
	}
	create(&binding)
	project := models.Project{OrganizationID: org.ID, Name: "binding", IdentityBindingID: &binding.ID}
	connection := models.VCSConnection{OrganizationID: org.ID, Provider: models.VCSProviderGitHub}
	create(&project, &connection)
	source := models.Workspace{ProjectID: project.ID, Name: "source"}
	create(&source)

	runs := repository.NewRunRepository(db)
	now := time.Now()

	// queue adds what makes the platform create a run in the workspace.
	queue := map[string]func(*testing.T, *models.Workspace){
		"trigger": func(_ *testing.T, ws *models.Workspace) {
			create(&models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded, Source: "tfe-vcs"},
				&models.RunTrigger{WorkspaceID: ws.ID, SourceableID: source.ID})
		},
		"push": func(t *testing.T, ws *models.Workspace) {
			queueDelivery(t, runs, ws, vcsdispatch.Capture{Commit: strings.Repeat("a", 40), Branch: "main", SourceBranch: "main", AtHead: true})
		},
		"pull-request": func(t *testing.T, ws *models.Workspace) {
			queueDelivery(t, runs, ws, vcsdispatch.Capture{Commit: strings.Repeat("b", 40), Branch: "main", SourceBranch: "feature", PRNumber: 7, Speculative: true})
		},
	}
	refused := map[string]string{}
	for kind, add := range queue {
		for _, pool := range []*models.AgentPool{&offering, &other} {
			ws := models.Workspace{
				ProjectID: project.ID, Name: kind + "-" + pool.Name, ExecutionMode: "agent", AgentPoolID: &pool.ID,
				VCSConnectionID: &connection.ID, VCSRepository: "example/repository", VCSBranch: "main", AutoQueueRuns: true, SpeculativeEnabled: true,
			}
			create(&ws)
			add(t, &ws)
			refused[ws.ID] = ""
			if pool == &other {
				refused[ws.ID] = `"deploy"`
			}
		}
	}
	create(&models.Run{WorkspaceID: source.ID, Status: models.RunStatusApplied, Operation: models.RunOperationPlanAndApply, CompletedAt: &now})
	if err := processRunTriggers(t.Context(), runs); err != nil {
		t.Fatal(err)
	}

	for id, reason := range refused {
		var ws models.Workspace
		if err := db.Take(&ws, "id = ?", id).Error; err != nil {
			t.Fatal(err)
		}
		t.Run(ws.Name, func(t *testing.T) {
			var stored []models.Run
			if err := db.Find(&stored, "workspace_id = ?", id).Error; err != nil || len(stored) != 1 {
				t.Fatalf("runs = %d, %v, want one", len(stored), err)
			}
			run := stored[0]
			if reason == "" {
				if run.Status != models.RunStatusPending || run.ErrorMessage != "" {
					t.Errorf("run = %s %q, want it pending", run.Status, run.ErrorMessage)
				}
				return
			}
			if run.Status != models.RunStatusErrored || !strings.Contains(run.ErrorMessage, reason) {
				t.Errorf("run = %s %q, want it errored with the binding %s named", run.Status, run.ErrorMessage, reason)
			}
		})
	}
}

func queueDelivery(t *testing.T, runs *repository.RunRepository, ws *models.Workspace, c vcsdispatch.Capture) {
	t.Helper()
	dispatch := vcsdispatch.Dispatcher{Runs: runs}
	if _, created, err := dispatch.QueueRun(t.Context(), ws, c, nil); err != nil || !created {
		t.Fatalf("queueing the delivery = %t, %v", created, err)
	}
}
