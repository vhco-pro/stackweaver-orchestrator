// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// TestUpdateOrganizationAccessFromRequest tests that
// the updateOrganizationAccessFromRequest function properly handles mutual exclusivity
// for radio button groups (projects, workspaces, team permissions).
func TestUpdateOrganizationAccessFromRequest(t *testing.T) {
	handler := &TeamHandlerV2{}

	tests := []struct {
		name           string
		initialAccess  *models.TeamOrganizationAccess
		requestAccess  map[string]interface{}
		expectedAccess *models.TeamOrganizationAccess
		description    string
	}{
		// The TFE permissions are stored as sent. The tfe provider sends all of them on every write.
		{
			name:          "Every TFE permission the request turns on is stored",
			initialAccess: &models.TeamOrganizationAccess{TeamID: uuid.New()},
			requestAccess: map[string]interface{}{
				"manage-projects": true, "read-projects": true, "manage-workspaces": true, "read-workspaces": true,
				"manage-organization-access": true, "manage-teams": true, "manage-membership": true,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageProjects: true, ReadProjects: true, ManageWorkspaces: true, ReadWorkspaces: true,
				ManageOrganizationAccess: true, ManageTeams: true, ManageMembership: true,
			},
			description: "One permission must not clear another the same request turns on",
		},
		{
			name: "A permission the request leaves out keeps its value",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID: uuid.New(), ManageOrganizationAccess: true, ManageProjects: true,
			},
			requestAccess: map[string]interface{}{"manage-teams": true, "read-projects": true},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageOrganizationAccess: true, ManageTeams: true, ManageProjects: true, ReadProjects: true,
			},
			description: "Turning one permission on must not turn another off",
		},

		{
			name: "Setting manage-projects to false does not affect read-projects",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:         uuid.New(),
				ManageProjects: true,
				ReadProjects:   false,
			},
			requestAccess: map[string]interface{}{
				"manage-projects": false,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageProjects: false,
				ReadProjects:   false,
			},
			description: "When setting manage-projects to false, read-projects should remain false (not cleared, just set to false)",
		},

		// Non-mutually-exclusive permissions should update independently
		{
			name: "Non-mutually-exclusive permissions update independently",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:         uuid.New(),
				ManagePolicies: true,
				ManageProjects: true,
			},
			requestAccess: map[string]interface{}{
				"manage-policies": false,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManagePolicies: false,
				ManageProjects: true, // Should remain unchanged
			},
			description: "Non-mutually-exclusive permissions should update independently",
		},
		// Multiple mutually exclusive groups in one request
		{
			name: "Multiple mutually exclusive groups update correctly",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:         uuid.New(),
				ReadProjects:   true,
				ReadWorkspaces: true,
			},
			requestAccess: map[string]interface{}{
				"manage-projects":   true,
				"manage-workspaces": true,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageProjects:   true,
				ReadProjects:     true,
				ManageWorkspaces: true,
				ReadWorkspaces:   true,
			},
			description: "Several groups update in one request",
		},
		// Ansible permissions: manage-ansible and read-ansible are mutually exclusive
		{
			name: "Setting manage-ansible clears read-ansible",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:      uuid.New(),
				ReadAnsible: true,
			},
			requestAccess: map[string]interface{}{
				"manage-ansible": true,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageAnsible: true,
				ReadAnsible:   false,
			},
			description: "When setting manage-ansible to true, read-ansible should be cleared",
		},
		{
			name: "Setting read-ansible clears manage-ansible",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:        uuid.New(),
				ManageAnsible: true,
			},
			requestAccess: map[string]interface{}{
				"read-ansible": true,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageAnsible: false,
				ReadAnsible:   true,
			},
			description: "When setting read-ansible to true, manage-ansible should be cleared",
		},
		{
			name: "Setting manage-ansible to false does not affect read-ansible",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:        uuid.New(),
				ManageAnsible: true,
				ReadAnsible:   false,
			},
			requestAccess: map[string]interface{}{
				"manage-ansible": false,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageAnsible: false,
				ReadAnsible:   false,
			},
			description: "When setting manage-ansible to false, read-ansible should remain unchanged",
		},
		{
			name: "Ansible permissions are independent from workspace permissions",
			initialAccess: &models.TeamOrganizationAccess{
				TeamID:           uuid.New(),
				ManageWorkspaces: true,
			},
			requestAccess: map[string]interface{}{
				"manage-ansible": true,
			},
			expectedAccess: &models.TeamOrganizationAccess{
				ManageWorkspaces: true, // Should remain unchanged
				ManageAnsible:    true,
			},
			description: "Setting manage-ansible should not affect workspace permissions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a copy of initial access to avoid modifying the test case
			orgAccess := &models.TeamOrganizationAccess{
				TeamID:                   tt.initialAccess.TeamID,
				ManagePolicies:           tt.initialAccess.ManagePolicies,
				ManagePolicyOverrides:    tt.initialAccess.ManagePolicyOverrides,
				ManageVCSSettings:        tt.initialAccess.ManageVCSSettings,
				ManageProviders:          tt.initialAccess.ManageProviders,
				ManageModules:            tt.initialAccess.ManageModules,
				ManageRunTasks:           tt.initialAccess.ManageRunTasks,
				AccessSecretTeams:        tt.initialAccess.AccessSecretTeams,
				ManageAgentPools:         tt.initialAccess.ManageAgentPools,
				ManageProjects:           tt.initialAccess.ManageProjects,
				ReadProjects:             tt.initialAccess.ReadProjects,
				ManageWorkspaces:         tt.initialAccess.ManageWorkspaces,
				ReadWorkspaces:           tt.initialAccess.ReadWorkspaces,
				ManageMembership:         tt.initialAccess.ManageMembership,
				ManageTeams:              tt.initialAccess.ManageTeams,
				ManageOrganizationAccess: tt.initialAccess.ManageOrganizationAccess,
				ManageAnsible:            tt.initialAccess.ManageAnsible,
				ReadAnsible:              tt.initialAccess.ReadAnsible,
			}

			// Apply the update
			handler.updateOrganizationAccessFromRequest(orgAccess, tt.requestAccess)

			// Verify the result
			if orgAccess.ManageProjects != tt.expectedAccess.ManageProjects {
				t.Errorf("%s: ManageProjects: expected %v, got %v", tt.description, tt.expectedAccess.ManageProjects, orgAccess.ManageProjects)
			}
			if orgAccess.ReadProjects != tt.expectedAccess.ReadProjects {
				t.Errorf("%s: ReadProjects: expected %v, got %v", tt.description, tt.expectedAccess.ReadProjects, orgAccess.ReadProjects)
			}
			if orgAccess.ManageWorkspaces != tt.expectedAccess.ManageWorkspaces {
				t.Errorf("%s: ManageWorkspaces: expected %v, got %v", tt.description, tt.expectedAccess.ManageWorkspaces, orgAccess.ManageWorkspaces)
			}
			if orgAccess.ReadWorkspaces != tt.expectedAccess.ReadWorkspaces {
				t.Errorf("%s: ReadWorkspaces: expected %v, got %v", tt.description, tt.expectedAccess.ReadWorkspaces, orgAccess.ReadWorkspaces)
			}
			if orgAccess.ManageOrganizationAccess != tt.expectedAccess.ManageOrganizationAccess {
				t.Errorf("%s: ManageOrganizationAccess: expected %v, got %v", tt.description, tt.expectedAccess.ManageOrganizationAccess, orgAccess.ManageOrganizationAccess)
			}
			if orgAccess.ManageTeams != tt.expectedAccess.ManageTeams {
				t.Errorf("%s: ManageTeams: expected %v, got %v", tt.description, tt.expectedAccess.ManageTeams, orgAccess.ManageTeams)
			}
			if orgAccess.ManageMembership != tt.expectedAccess.ManageMembership {
				t.Errorf("%s: ManageMembership: expected %v, got %v", tt.description, tt.expectedAccess.ManageMembership, orgAccess.ManageMembership)
			}
			if orgAccess.ManageAnsible != tt.expectedAccess.ManageAnsible {
				t.Errorf("%s: ManageAnsible: expected %v, got %v", tt.description, tt.expectedAccess.ManageAnsible, orgAccess.ManageAnsible)
			}
			if orgAccess.ReadAnsible != tt.expectedAccess.ReadAnsible {
				t.Errorf("%s: ReadAnsible: expected %v, got %v", tt.description, tt.expectedAccess.ReadAnsible, orgAccess.ReadAnsible)
			}
			if orgAccess.ManagePolicies != tt.expectedAccess.ManagePolicies {
				t.Errorf("%s: ManagePolicies: expected %v, got %v", tt.description, tt.expectedAccess.ManagePolicies, orgAccess.ManagePolicies)
			}
		})
	}
}

// A team whose access to all Ansible resources is taken away keeps none of the per-resource
// permissions that came with it, whether or not the request names them. Permissions the same request
// grants, and those of a team that never held the broad access, stay.
func TestUpdateOrganizationAccessFromRequest_LoweringAnsibleAccess(t *testing.T) {
	h := &TeamHandlerV2{}
	none := models.TeamOrganizationAccess{}
	granted := func(parent string) models.TeamOrganizationAccess {
		var access models.TeamOrganizationAccess
		h.updateOrganizationAccessFromRequest(&access, map[string]any{parent: true})
		return access
	}
	for _, tc := range []struct {
		name    string
		before  models.TeamOrganizationAccess
		request map[string]any
		want    models.TeamOrganizationAccess
	}{
		{"manage to none", granted("manage-ansible"), map[string]any{"manage-ansible": false}, none},
		{"manage to none, both named", granted("manage-ansible"), map[string]any{"manage-ansible": false, "read-ansible": false}, none},
		{"read to none", granted("read-ansible"), map[string]any{"read-ansible": false}, none},
		{"manage to read", granted("manage-ansible"), map[string]any{"manage-ansible": false, "read-ansible": true}, granted("read-ansible")},
		{
			"manage to one resource", granted("manage-ansible"),
			map[string]any{"manage-ansible": false, "read-ansible": false, "read-ansible-jobs": true},
			models.TeamOrganizationAccess{ReadAnsibleJobs: true},
		},
		{
			"one resource, the broad access never held",
			models.TeamOrganizationAccess{ReadAnsibleJobs: true},
			map[string]any{"manage-ansible": false, "read-ansible": false},
			models.TeamOrganizationAccess{ReadAnsibleJobs: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.before
			h.updateOrganizationAccessFromRequest(&got, tc.request)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
