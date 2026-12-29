// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package rbac

import "context"

// permissionLevels is the level an organization key needs for a permission to be in the list it
// reports for itself (GetEffectivePermissions). It serves that answer only: what a request may do is
// decided by the checks and heldToKeyLevel. A permission that is not here needs admin.
//
// At read is what a grant that only reads gives, at admin what the checks held to the key's level ask
// for, and at write the rest.
var permissionLevels = map[Permission]string{
	PermissionOrgReadAnsible:              "read",
	PermissionOrgReadProjects:             "read",
	PermissionOrgReadWorkspaces:           "read",
	PermissionOrgAccessSecretTeams:        "read",
	PermissionProjectRead:                 "read",
	PermissionWorkspaceRead:               "read",
	PermissionRunRead:                     "read",
	PermissionStateVersions:               "read",
	PermissionFullStateRead:               "read",
	PermissionVariables:                   "read",
	PermissionSentinelMocks:               "read",
	PermissionVariableSetsRead:            "read",
	PermissionAnsiblePlaybookRead:         "read",
	PermissionAnsibleInventoryRead:        "read",
	PermissionAnsibleCredentialRead:       "read",
	PermissionAnsibleJobTemplateRead:      "read",
	PermissionAnsibleJobRead:              "read",
	PermissionAnsibleScheduleRead:         "read",
	PermissionOrgManageAnsible:            "write",
	PermissionOrgManageProjects:           "write",
	PermissionOrgManageWorkspaces:         "write",
	PermissionOrgManageProviders:          "write",
	PermissionOrgManageModules:            "write",
	PermissionOrgManagePolicies:           "write",
	PermissionOrgManagePolicyOverrides:    "write",
	PermissionOrgManageRunTasks:           "write",
	PermissionProjectWrite:                "write",
	PermissionWorkspaceWrite:              "write",
	PermissionRunWrite:                    "write",
	PermissionFullStateWrite:              "write",
	PermissionRuns:                        "write",
	PermissionWorkspaceLocking:            "write",
	PermissionRunTasks:                    "write",
	PermissionVariableSets:                "write",
	PermissionAnsiblePlaybookWrite:        "write",
	PermissionAnsibleInventoryWrite:       "write",
	PermissionAnsibleCredentialWrite:      "write",
	PermissionAnsibleJobTemplateWrite:     "write",
	PermissionAnsibleJobExecute:           "write",
	PermissionAnsibleAdHocExecute:         "write",
	PermissionAnsibleScheduleWrite:        "write",
	PermissionOrgAdmin:                    "admin",
	PermissionOrgManageMembership:         "admin",
	PermissionOrgManageTeams:              "admin",
	PermissionOrgManageOrganizationAccess: "admin",
	PermissionOrgManageVCSSettings:        "admin",
	PermissionOrgManageWorkloadIdentity:   "admin",
	PermissionOrgManageAgentPools:         "admin",
}

// withinKeyLevel is what is left of perms at the level of the request's key: all of them without a key
// or with an unrestricted one, and none with a key that names no level.
func withinKeyLevel(ctx context.Context, perms map[Permission]bool) map[Permission]bool {
	key, ok := requestKeyFrom(ctx)
	if !ok {
		return perms
	}
	within := make(map[Permission]bool, len(perms))
	for perm, granted := range perms {
		level, classified := permissionLevels[perm]
		if !classified {
			level = "admin"
		}
		if LevelReaches(key.Level, level) {
			within[perm] = granted
		}
	}
	return within
}
