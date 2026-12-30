// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestProjectMoveBlockers(t *testing.T) {
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	create := func(t *testing.T, row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	org := &models.Organization{Name: "move-blockers-" + uuid.NewString()[:8]}
	create(t, org)
	source := &models.Project{OrganizationID: org.ID, Name: "source"}
	dest := &models.Project{OrganizationID: org.ID, Name: "destination"}
	create(t, source)
	create(t, dest)
	ws := &models.Workspace{ProjectID: source.ID, Name: "moving"}
	create(t, ws)
	deniedPool := &models.AgentPool{OrganizationID: org.ID, Name: "project-only", AllowedProjects: []models.Project{*source}}
	directPool := &models.AgentPool{OrganizationID: org.ID, Name: "direct", AllowedWorkspaces: []models.Workspace{*ws}}
	excludingPool := &models.AgentPool{OrganizationID: org.ID, Name: "except-this", OrganizationScoped: true, ExcludedWorkspaces: []models.Workspace{*ws}}
	for _, pool := range []*models.AgentPool{deniedPool, directPool, excludingPool} {
		create(t, pool)
		for _, association := range []string{"AllowedProjects", "AllowedWorkspaces", "ExcludedWorkspaces"} {
			t.Cleanup(func() {
				if err := db.Model(pool).Association(association).Clear(); err != nil {
					t.Errorf("clearing pool %s %s: %v", pool.Name, association, err)
				}
			})
		}
	}
	binding := &models.IdentityBinding{
		OrganizationID: org.ID, AgentPoolID: directPool.ID, Name: "test-binding",
		Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "test",
	}
	image := &models.RunImage{
		OrganizationID: org.ID, Kind: models.RunImageKindTofu, Name: "test-image", Image: "other.example.test/tofu:latest",
	}
	create(t, binding)
	create(t, image)
	proposal := *ws
	proposal.ProjectID, proposal.Project = dest.ID, *dest
	proposal.Project.Organization = *org
	unknown := uuid.New()

	withPool := func(w *models.Workspace, poolID uuid.UUID) {
		w.Project.DefaultExecutionMode = "agent"
		w.Project.DefaultAgentPoolID = &poolID
	}
	withImage := func(w *models.Workspace) { w.Project.TofuRunImageID = &image.ID }
	limitedConnection := func(t *testing.T, project *models.Project) *models.VCSConnection {
		t.Helper()
		conn := &models.VCSConnection{
			OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "limited",
			InstallationID: uuid.NewString(), OrganizationScoped: new(false),
		}
		create(t, conn)
		allowed := db.Model(conn).Omit("AllowedProjects.*").Association("AllowedProjects")
		if err := allowed.Append(project); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := allowed.Clear(); err != nil {
				t.Errorf("clearing the allowed projects of the connection: %v", err)
			}
		})
		return conn
	}
	grantCredential := func(t *testing.T, conn *models.VCSConnection) {
		t.Helper()
		credential := &models.GitCredential{
			OrganizationID: org.ID, Kind: models.GitCredentialKindGitHubApp, Name: "limited",
			Host: "github.com", PathPrefix: "acme", VCSConnectionID: &conn.ID,
		}
		create(t, credential)
		create(t, &models.GitCredentialWorkspace{GitCredentialID: credential.ID, WorkspaceID: ws.ID})
	}
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, *models.Workspace)
		want    []string
	}{
		{name: "fits with platform settings"},
		{name: "allows a workspace directly", prepare: func(_ *testing.T, w *models.Workspace) { withPool(w, directPool.ID) }},
		{name: "inherited pool allows source only", prepare: func(_ *testing.T, w *models.Workspace) { withPool(w, deniedPool.ID) }, want: []string{"execution-target"}},
		{name: "excluded from organization pool", prepare: func(_ *testing.T, w *models.Workspace) { withPool(w, excludingPool.ID) }, want: []string{"execution-target"}},
		{name: "missing pool", prepare: func(_ *testing.T, w *models.Workspace) { withPool(w, unknown) }, want: []string{"execution-target"}},
		{name: "unsupported mode", prepare: func(_ *testing.T, w *models.Workspace) {
			w.ExecutionMode = "invalid"
			v := true
			w.ExecutionOverwritten = &v
		}, want: []string{"execution-target"}},
		{name: "inherited binding belongs to another pool", prepare: func(_ *testing.T, w *models.Workspace) {
			withPool(w, excludingPool.ID)
			w.Project.IdentityBindingID = &binding.ID
		}, want: []string{"execution-target", "identity-binding"}},
		{name: "hosted pool with inherited customer binding", prepare: func(_ *testing.T, w *models.Workspace) {
			w.Project.IdentityBindingID = &binding.ID
		}, want: []string{"identity-binding"}},
		{name: "inherited binding fits", prepare: func(_ *testing.T, w *models.Workspace) {
			withPool(w, directPool.ID)
			w.Project.IdentityBindingID = &binding.ID
		}},
		{name: "disallowed image registry", prepare: func(_ *testing.T, w *models.Workspace) { withImage(w) }, want: []string{"run-image"}},
		{name: "missing image", prepare: func(_ *testing.T, w *models.Workspace) { w.RunImageID = &unknown }, want: []string{"run-image"}},
		{name: "preparation image of a disallowed registry", prepare: func(_ *testing.T, w *models.Workspace) {
			w.PreparationTool, w.PreparationRunImageID = "cdk-terrain", &image.ID
		}, want: []string{"preparation-image"}},
		{name: "missing preparation image", prepare: func(_ *testing.T, w *models.Workspace) {
			w.PreparationTool, w.PreparationRunImageID = "cdk-terrain", &unknown
		}, want: []string{"preparation-image"}},
		{name: "active preparation of a canceled run", prepare: func(t *testing.T, w *models.Workspace) {
			run := &models.Run{WorkspaceID: w.ID, Status: models.RunStatusCancelled}
			create(t, run)
			create(t, &models.WorkItem{Kind: models.WorkItemConfigurationPrepare, OrganizationID: org.ID, RunID: &run.ID})
		}, want: []string{"unfinished-preparation"}},
		{name: "repository connection limited to the source", prepare: func(t *testing.T, w *models.Workspace) {
			w.VCSConnectionID = &limitedConnection(t, source).ID
		}, want: []string{"vcs-connection"}},
		{name: "repository connection limited to the destination", prepare: func(t *testing.T, w *models.Workspace) {
			w.VCSConnectionID = &limitedConnection(t, dest).ID
		}},
		{name: "Git credential of a connection limited to the source", prepare: func(t *testing.T, _ *models.Workspace) {
			grantCredential(t, limitedConnection(t, source))
		}, want: []string{"git-credential-connection"}},
		{name: "Git credential of a connection limited to the destination", prepare: func(t *testing.T, _ *models.Workspace) {
			grantCredential(t, limitedConnection(t, dest))
		}},
		{name: "run waiting for confirmation", prepare: func(t *testing.T, w *models.Workspace) {
			create(t, &models.Run{WorkspaceID: w.ID, Status: models.RunStatusPlanned})
		}, want: []string{"unfinished-run"}},
		{name: "unfinished snapshot", prepare: func(t *testing.T, w *models.Workspace) {
			run := &models.Run{WorkspaceID: w.ID, Status: models.RunStatusErrored}
			create(t, run)
			create(t, &models.WorkItem{Kind: models.WorkItemConfigurationSnapshot, OrganizationID: org.ID, RunID: &run.ID})
		}, want: []string{"unfinished-snapshot"}},
		{name: "unfinished snapshot owned by a deleted project", prepare: func(t *testing.T, w *models.Workspace) {
			retired := &models.Project{OrganizationID: org.ID, Name: "retired"}
			create(t, retired)
			if err := db.Delete(retired).Error; err != nil {
				t.Fatal(err)
			}
			run := &models.Run{WorkspaceID: w.ID, Status: models.RunStatusErrored}
			create(t, run)
			create(t, &models.WorkItem{
				Kind: models.WorkItemConfigurationSnapshot, OrganizationID: org.ID, ProjectID: &retired.ID, RunID: &run.ID,
			})
		}},
		{name: "state write still held", prepare: func(t *testing.T, w *models.Workspace) {
			run := &models.Run{WorkspaceID: w.ID, Status: models.RunStatusErrored}
			create(t, run)
			now := time.Now()
			create(t, &models.RunnerMutationAttempt{
				WorkspaceID: w.ID, RunID: run.ID, Attempt: 1, OrganizationID: org.ID,
				InputStateAbsent: true, PlanDigest: make([]byte, 32),
				AuthorizedAt: now, ExecutionDeadline: now, ReportDeadline: now,
			})
		}, want: []string{"state-write-hold"}},
		{name: "canceled apply that still holds the state", prepare: func(t *testing.T, w *models.Workspace) {
			create(t, &models.Run{WorkspaceID: w.ID, Status: models.RunStatusCancelled, ClaimedPhase: "apply", HoldsState: true})
		}, want: []string{"unfinished-run"}},
		{name: "timed-out apply that has not confirmed its stop", prepare: func(t *testing.T, w *models.Workspace) {
			create(t, &models.Run{WorkspaceID: w.ID, Status: models.RunStatusErrored, ClaimedPhase: "apply", HoldsState: true})
		}, want: []string{"unfinished-run"}},
		{name: "canceled apply that has reported", prepare: func(t *testing.T, w *models.Workspace) {
			create(t, &models.Run{WorkspaceID: w.ID, Status: models.RunStatusCancelled, ClaimedPhase: "apply"})
		}},
		{name: "pending run and image", prepare: func(t *testing.T, w *models.Workspace) {
			withImage(w)
			create(t, &models.Run{WorkspaceID: w.ID, Status: models.RunStatusPending})
		}, want: []string{"run-image", "unfinished-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := proposal
			if tc.prepare != nil {
				tc.prepare(t, &p)
			}
			blockers, err := ProjectMoveBlockers(db.WithContext(t.Context()), &p, []string{"approved.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, blocker := range blockers {
				got = append(got, blocker.Code)
				if blocker.Detail == "" {
					t.Errorf("blocker %s lacks instructions", blocker.Code)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("blockers = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("binding's allowed projects", func(t *testing.T) {
		t.Skip("Pending docs/internal/plans/infrastructure/runners/scoped-cloud-identities.md")
	})
	t.Run("held identity subject", func(t *testing.T) {
		t.Skip("Pending docs/internal/plans/infrastructure/runners/scoped-cloud-identities.md")
	})
}
