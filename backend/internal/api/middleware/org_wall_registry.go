// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import "github.com/google/uuid"

// resolver adapters - one per resource type. Each wraps an OrgResolver
// method so a route entry can reference it by value.
var (
	rOrgMembership          = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByOrgMembershipID(v) }
	rProject                = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByProjectID(v) }
	rWorkspace              = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByWorkspaceID(v) }
	rPreparation            = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByPreparationID(v) }
	rRun                    = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRunID(v) }
	rWorkItem               = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByWorkItemID(v) }
	rIdentityBinding        = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByIdentityBindingID(v) }
	rPullSecret             = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByPullSecretID(v) }
	rRunImage               = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRunImageID(v) }
	rRunTrigger             = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRunTriggerID(v) }
	rNotificationConfig     = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByNotificationConfigID(v) }
	rChangeRequest          = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByChangeRequestID(v) }
	rRunTask                = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRunTaskID(v) }
	rTaskStage              = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTaskStageID(v) }
	rTaskResult             = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTaskResultID(v) }
	rTaskResultOutcome      = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTaskResultOutcomeID(v) }
	rConfigVersion          = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByConfigVersionID(v) }
	rStateVersion           = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByStateVersionID(v) }
	rStateVersionOutput     = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByStateVersionOutputID(v) }
	rVariable               = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByVariableID(v) }
	rVariableSet            = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByVariableSetID(v) }
	rGitCredential          = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByGitCredentialID(v) }
	rTeam                   = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTeamID(v) }
	rTeamWorkspaceAccess    = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTeamWorkspaceAccessID(v) }
	rTeamProjectAccess      = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByTeamProjectAccessID(v) }
	rAgentPool              = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAgentPoolID(v) }
	rAuthToken              = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAuthTokenID(v) }
	rRunner                 = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRunnerID(v) }
	rVCSConnection          = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByVCSConnectionID(v) }
	rOIDCConfig             = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByOIDCConfigID(v) }
	rRegistryProvider       = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByRegistryProviderID(v) }
	rAnsibleInventory       = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleInventoryID(v) }
	rAnsibleHost            = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleHostID(v) }
	rAnsibleGroup           = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleGroupID(v) }
	rAnsibleInventorySource = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleInventorySourceID(v) }
	rAnsibleCredential      = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleCredentialID(v) }
	rAnsibleCredentialType  = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleCredentialTypeID(v) }
	rAnsiblePlaybook        = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsiblePlaybookID(v) }
	rAnsibleJobTemplate     = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleJobTemplateID(v) }
	rAnsibleJobTemplateVar  = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleJobTemplateVariableID(v) }
	rAnsibleJob             = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleJobID(v) }
	rAnsibleSchedule        = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleScheduleID(v) }
	rAnsibleWorkflow        = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleWorkflowID(v) }
	rAnsibleWorkflowNode    = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleWorkflowNodeID(v) }
	rAnsibleWorkflowEdge    = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleWorkflowEdgeID(v) }
	rAnsibleInventorySync   = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleInventorySyncID(v) }
	rAnsibleNotifTemplate   = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleNotificationTemplateID(v) }
	rAnsibleWorkflowJob     = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleWorkflowJobID(v) }
	rAnsibleWorkflowNodeJob = func(r OrgResolver, v string) (uuid.UUID, error) { return r.ByAnsibleWorkflowNodeJobID(v) }
)

func orgByName() routeEntry { return routeEntry{orgNameParam: "name"} }
func agnostic() routeEntry  { return routeEntry{agnostic: true} }

// handlerScopedRoute is an agnostic route whose handler performs the token's own authorization, so
// the wall does not hold an org-bound key to a coarse scope level there (the launcher registration
// routes, and the platform-admin routes whose handler answers a non-administrator 404).
func handlerScopedRoute() routeEntry { return routeEntry{agnostic: true, handlerScoped: true} }

func vcsConnection() routeEntry {
	return routeEntry{param: "id", resolve: rVCSConnection, missing: "VCS connection not found"}
}

func resource(p string, f resolverFunc) routeEntry {
	return routeEntry{param: p, resolve: f}
}

// concealedResource also hides token policy refusals for a parent the handler authorizes.
func concealedResource(p string, f resolverFunc) routeEntry {
	entry := resource(p, f)
	entry.missing, entry.concealed, entry.record = outsideOrgDetail, true, noTeamRecord
	return entry
}

// varset classifies a route under one variable set. Its variables are resolved through the set too: the
// handler finds a variable only within the set the caller was authorized on.
// team is a route that reads a team by id. A team the caller does not see is answered as a
// missing one by the handler, so the wall answers a missing team the same way, and gives that
// answer for every refusal of its own on a team that exists.
func team() routeEntry {
	return routeEntry{param: "id", resolve: rTeam, missing: "Team not found", concealed: true, record: recordTeam}
}

// teamRow is a route that names something of a team by its own id: the team's access to a workspace
// or a project, or a notification configuration, which may be a team's. The handler answers one
// whose team the caller does not see as missing, so the wall answers a missing one the same way,
// and gives that answer for every refusal of its own on one that exists.
func teamRow(param string, resolve resolverFunc, record teamRecord, missing string) routeEntry {
	return routeEntry{param: param, resolve: resolve, missing: missing, concealed: true, record: record}
}

func varset() routeEntry {
	return routeEntry{param: "id", resolve: rVariableSet, missing: "Variable set not found"}
}

// wallRegistry classifies every authenticated /api/v2 route for the
// org-resolution wall, keyed by its gin c.FullPath() pattern. Any api-key
// request to a route absent from this map is denied (fail-closed), so a new
// route cannot silently bypass tenant isolation.
//
// Routes registered directly on the root router (the token-in-query upload
// endpoint, VCS/Zitadel webhooks, public registry v1/v2, OIDC .well-known)
// are NOT under the v2 group and therefore never reach this wall.
var wallRegistry = map[string]routeEntry{
	// --- ping / global ---
	"/api/v2/organizations/:name/deleted-workspaces":    orgByName(),
	"/api/v2/organizations/:name/deleted-projects":      orgByName(),
	"/api/v2/deleted-organizations":                     agnostic(),
	"/api/v2/deleted-organizations/:id/actions/restore": agnostic(),
	"/api/v2/deleted-organizations/:id/actions/purge":   agnostic(),
	// Recovery actions resolve the physical row and apply the wall to its owning organization.
	"/api/v2/deleted-workspaces/:id/actions/restore": handlerScopedRoute(),
	"/api/v2/deleted-workspaces/:id/actions/purge":   handlerScopedRoute(),
	"/api/v2/deleted-projects/:id/actions/restore":   handlerScopedRoute(),
	"/api/v2/deleted-projects/:id/actions/purge":     handlerScopedRoute(),

	"/api/v2/ping": agnostic(),
	// The handler calls platformadmin.Service.Require (#132).
	"/api/v2/admin/terraform-versions":     handlerScopedRoute(),
	"/api/v2/admin/terraform-versions/:id": handlerScopedRoute(),
	"/api/v2/terraform-versions":           agnostic(),
	// The built-in tool definitions, the same for every organization.
	"/api/v2/preparation-tools":       agnostic(),
	"/api/v2/preparations/:id":        resource("id", rPreparation),
	"/api/v2/preparations/:id/output": resource("id", rPreparation),
	// TFE GitHub App installations (#938). No organization in the path: the handler answers only
	// with installations connected in the caller's organizations, an organization token's own
	// organization alone, and never consults the token owner's memberships for such a token.
	"/api/v2/github-app/installations":    agnostic(),
	"/api/v2/github-app/installation/:id": agnostic(),
	// Platform administration (#132): install-wide, no organization to resolve. The admin
	// handlers call platformadmin.Service.Require, which is the whole check and never consults
	// the key owner's memberships; the settings read answers every authenticated identity.
	"/api/v2/admin/users":                               handlerScopedRoute(),
	"/api/v2/admin/users/:id/actions/grant_admin":       handlerScopedRoute(),
	"/api/v2/admin/users/:id/actions/revoke_admin":      handlerScopedRoute(),
	"/api/v2/admin/organizations":                       handlerScopedRoute(),
	"/api/v2/admin/organizations/:name":                 handlerScopedRoute(),
	"/api/v2/admin/organizations/:name/hosted-capacity": handlerScopedRoute(),
	"/api/v2/admin/organizations/:name/usage":           handlerScopedRoute(),
	"/api/v2/admin/organizations/:name/storage":         handlerScopedRoute(),
	"/api/v2/admin/usage-organizations":                 handlerScopedRoute(),
	// The platform audit verify route calls platformadmin.Service.Require like the routes above.
	"/api/v2/admin/audit-events/actions/verify": handlerScopedRoute(),
	"/api/v2/admin/audit-protection":            handlerScopedRoute(),
	"/api/v2/platform/settings":                 handlerScopedRoute(),
	"/api/v2/admin/welcome-results":             handlerScopedRoute(),
	"/api/v2/activities":                        agnostic(),
	"/api/v2/activities/recent":                 agnostic(),
	// The dashboard is cross-organization by construction: it answers for every membership the
	// caller has, so there is no single target org to resolve.
	"/api/v2/dashboard/stats":      agnostic(),
	"/api/v2/dashboard/operations": agnostic(),

	// --- own user tokens (user-bound, no target org) ---
	// Agnostic only because there is no organization for the wall to resolve. It is not an
	// invitation to token callers: the group carries InteractiveOnly (v2/routes/routes.go), which
	// refuses every token identity, so what the wall lets through here the group then denies.
	"/api/v2/tokens":     agnostic(),
	"/api/v2/tokens/:id": agnostic(),

	// --- current account (tfe_current_user) ---
	"/api/v2/account/details": agnostic(),
	// Agnostic only because there is no organization for the wall to resolve. The route carries
	// InteractiveOnly (v2/routes/routes.go), which refuses every token identity, so what the wall
	// lets through here the route then denies: an account update acts on the signed-in person.
	"/api/v2/account/update": agnostic(),

	"/api/v2/account/organization-invitations":                     agnostic(),
	"/api/v2/account/organization-invitations/:id/actions/accept":  agnostic(),
	"/api/v2/account/organization-invitations/:id/actions/decline": agnostic(),
	// The signed-in person's welcome page; both routes carry InteractiveOnly like the ones above.
	"/api/v2/account/welcome":                 agnostic(),
	"/api/v2/account/organization-name-check": agnostic(),

	// --- organizations ---
	// List + create carry no single target org (create has no parent).
	"/api/v2/organizations":                            orgListCreate(),
	"/api/v2/organizations/:name":                      orgByName(),
	"/api/v2/organizations/:name/analytics":            orgByName(),
	"/api/v2/organizations/:name/hosted-capacity":      orgByName(),
	"/api/v2/organizations/:name/work-items":           orgByName(),
	"/api/v2/organizations/:name/analytics/executions": orgByName(),
	"/api/v2/organizations/:name/usage":                orgByName(),
	"/api/v2/organizations/:name/entitlement-set":      orgByName(),
	// The wall answers an unknown organization 404 for every token; the handler then refuses every
	// token and admits only the organization's owners in a browser session.
	"/api/v2/organizations/:name/audit-events/actions/verify": orgByName(),
	"/api/v2/organizations/:name/organization-memberships":    orgByName(),
	"/api/v2/organizations/:name/effective-permissions":       orgByName(),
	"/api/v2/organizations/:name/authentication-token":        orgByName(),
	"/api/v2/organizations/:name/explorer/bulk-actions":       orgByName(),
	"/api/v2/organizations/:name/change-requests":             orgByName(),
	"/api/v2/organization-memberships/:id":                    resource("id", rOrgMembership),

	// --- teams ---
	"/api/v2/organizations/:name/teams":                        orgByName(),
	"/api/v2/organizations/:name/teams/:teamName":              orgByName(),
	"/api/v2/teams/:id":                                        team(),
	"/api/v2/teams/:id/authentication-token":                   team(),
	"/api/v2/teams/:id/relationships/organization-memberships": team(),
	"/api/v2/teams/:id/relationships/users":                    team(),

	// --- projects ---
	"/api/v2/organizations/:name/projects":                      orgByName(),
	"/api/v2/organizations/:name/projects/:project_name":        orgByName(),
	"/api/v2/projects/:id":                                      resource("id", rProject),
	"/api/v2/projects/:id/varsets":                              concealedResource("id", rProject),
	"/api/v2/projects/:id/relationships/tag-bindings":           resource("id", rProject),
	"/api/v2/projects/:id/tag-bindings":                         resource("id", rProject),
	"/api/v2/projects/:id/notification-configurations":          resource("id", rProject),
	"/api/v2/projects/:id/effective-tag-bindings":               resource("id", rProject),
	"/api/v2/projects/:id/ansible-config":                       resource("id", rProject),
	"/api/v2/projects/:id/effective-team-access":                resource("id", rProject),
	"/api/v2/projects/:id/relationships/team-access":            resource("id", rProject),
	"/api/v2/projects/:id/relationships/team-access/:access_id": teamRow("access_id", rTeamProjectAccess, recordTeamProjectAccess, "Team project access not found"),

	// --- agent pools ---
	"/api/v2/organizations/:name/agent-pools": orgByName(),
	"/api/v2/agent-pools/:id":                 resource("id", rAgentPool),
	"/api/v2/agent-pools/:id/agents":          resource("id", rAgentPool),

	"/api/v2/agent-pools/:id/authentication-tokens":    resource("id", rAgentPool),
	"/api/v2/agent-pools/:id/identity-bindings":        resource("id", rAgentPool),
	"/api/v2/identity-bindings/:id":                    resource("id", rIdentityBinding),
	"/api/v2/organizations/:name/identity-bindings":    orgByName(),
	"/api/v2/agent-pools/:id/pull-secrets":             resource("id", rAgentPool),
	"/api/v2/pull-secrets/:id":                         resource("id", rPullSecret),
	"/api/v2/organizations/:name/run-images":           orgByName(),
	"/api/v2/run-images/:id":                           resource("id", rRunImage),
	"/api/v2/authentication-tokens/:id":                resource("id", rAuthToken),
	"/api/v2/authentication-tokens/:id/actions/rotate": resource("id", rAuthToken),

	// --- OIDC configurations ---
	"/api/v2/organizations/:name/oidc-configurations": orgByName(),
	"/api/v2/oidc-configurations/:id":                 resource("id", rOIDCConfig),

	// --- runners (management API) ---
	"/api/v2/organizations/:name/runners":       orgByName(),
	"/api/v2/organizations/:name/runners/stats": orgByName(),
	"/api/v2/runners/:id":                       resource("id", rRunner),
	"/api/v2/runners/:id/actions/drain":         resource("id", rRunner),

	// --- ansible config (org/project) ---
	"/api/v2/organizations/:name/ansible-config":           orgByName(),
	"/api/v2/organizations/:name/ansible-config/effective": orgByName(),

	// --- webhook events ---
	"/api/v2/organizations/:name/webhook-events": orgByName(),

	// --- workspaces ---
	"/api/v2/organizations/:name/workspaces":                                     orgByName(),
	"/api/v2/organizations/:name/workspace-tag-values":                           orgByName(),
	"/api/v2/organizations/:name/workspaces/:workspace_name":                     orgByName(),
	"/api/v2/organizations/:name/workspaces/:workspace_name/actions/safe-delete": orgByName(),
	"/api/v2/terraform/workspaces/:id":                                           resource("id", rWorkspace),
	"/api/v2/workspaces/:id":                                                     resource("id", rWorkspace),
	"/api/v2/workspaces/:id/varsets":                                             concealedResource("id", rWorkspace),
	"/api/v2/workspaces/:id/preparation":                                         resource("id", rWorkspace),
	"/api/v2/workspaces/:id/relationships/ssh-key":                               resource("id", rWorkspace),
	"/api/v2/workspaces/:id/relationships/tags":                                  resource("id", rWorkspace),
	"/api/v2/workspaces/:id/tag-bindings":                                        resource("id", rWorkspace),
	"/api/v2/workspaces/:id/notification-configurations":                         resource("id", rWorkspace),
	"/api/v2/notification-configurations/:id":                                    teamRow("id", rNotificationConfig, recordNotificationConfig, "Notification configuration not found"),
	"/api/v2/notification-configurations/:id/actions/verify":                     teamRow("id", rNotificationConfig, recordNotificationConfig, "Notification configuration not found"),
	"/api/v2/teams/:id/notification-configurations":                              team(),
	"/api/v2/workspaces/:id/change-requests":                                     resource("id", rWorkspace),
	"/api/v2/workspaces/change-requests/:id":                                     resource("id", rChangeRequest),
	// Run tasks (tfe_organization_run_task / tfe_workspace_run_task). The task-result callback and
	// plans/:id/json-output live on the ROOT router (token-authenticated) and never reach this wall.
	"/api/v2/organizations/:name/tasks":                     orgByName(),
	"/api/v2/tasks/:id":                                     resource("id", rRunTask),
	"/api/v2/tasks/:id/plan-data":                           resource("id", rRunTask),
	"/api/v2/workspaces/:id/run-tasks/:task_id/plan-access": resource("id", rWorkspace),
	"/api/v2/workspaces/:id/tasks":                          resource("id", rWorkspace),
	"/api/v2/workspaces/:id/tasks/:tid":                     resource("id", rWorkspace),
	"/api/v2/task-stages/:id":                               resource("id", rTaskStage),
	"/api/v2/task-stages/:id/actions/override":              resource("id", rTaskStage),
	"/api/v2/task-results/:id":                              resource("id", rTaskResult),
	"/api/v2/task-results/:id/outcomes":                     resource("id", rTaskResult),
	"/api/v2/task-result-outcomes/:id":                      resource("id", rTaskResultOutcome),
	// Root-router dual-auth downloads: the wall runs in their composed chain only for
	// NON-task-token callers (the TaskTokenGate serves token requests before the wall).
	"/api/v2/plans/:id/json-output":                           resource("id", rRun),
	"/api/v2/configuration-versions/:id/download":             resource("id", rConfigVersion),
	"/api/v2/workspaces/:id/effective-tag-bindings":           resource("id", rWorkspace),
	"/api/v2/workspaces/:id/project-move":                     resource("id", rWorkspace),
	"/api/v2/workspaces/:id/effective-settings":               resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/lock":                     resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/unlock":                   resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/force-unlock":             resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/verify-runner-isolation":  resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/authorize-state-recovery": resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/settle-state-recovery":    resource("id", rWorkspace),
	"/api/v2/workspaces/:id/actions/safe-delete":              resource("id", rWorkspace),
	"/api/v2/workspaces/:id/runs":                             resource("id", rWorkspace),
	"/api/v2/workspaces/:id/run-triggers":                     resource("id", rWorkspace),
	"/api/v2/run-triggers/:id":                                resource("id", rRunTrigger),
	"/api/v2/workspaces/:id/configuration-versions":           resource("id", rWorkspace),
	"/api/v2/workspaces/:id/diagram-availability":             resource("id", rWorkspace),
	"/api/v2/workspaces/:id/diagram":                          resource("id", rWorkspace),
	"/api/v2/workspaces/:id/state-versions":                   resource("id", rWorkspace),
	"/api/v2/workspaces/:id/state-versions/remove-resource":   resource("id", rWorkspace),
	"/api/v2/workspaces/:id/kept-states":                      resource("id", rWorkspace),
	"/api/v2/workspaces/:id/current-state-version":            resource("id", rWorkspace),
	"/api/v2/workspaces/:id/current-state-version-outputs":    resource("id", rWorkspace),
	"/api/v2/workspaces/:id/current-state-version-resources":  resource("id", rWorkspace),
	"/api/v2/workspaces/:id/vars":                             resource("id", rWorkspace),
	"/api/v2/workspaces/:id/all-vars":                         concealedResource("id", rWorkspace),
	"/api/v2/workspaces/:id/vars/:variable_id":                resource("variable_id", rVariable),
	"/api/v2/workspaces/:id/platform-variables":               resource("id", rWorkspace),

	// --- team access (workspace) ---
	// Collection routes carry team+workspace in the body and are validated
	// by the handler; the wall treats them as agnostic.
	// Target arrives in the body (POST) or filter[workspace][id] (GET); both handlers
	// call AuthorizeBodyResolvedOrg themselves (#806).
	"/api/v2/team-workspaces":                                     agnostic(),
	"/api/v2/team-workspaces/:id":                                 teamRow("id", rTeamWorkspaceAccess, recordTeamWorkspaceAccess, "Team workspace access not found"),
	"/api/v2/workspaces/:id/effective-team-access":                resource("id", rWorkspace),
	"/api/v2/workspaces/:id/relationships/team-access":            resource("id", rWorkspace),
	"/api/v2/workspaces/:id/relationships/team-access/:access_id": teamRow("access_id", rTeamWorkspaceAccess, recordTeamWorkspaceAccess, "Team workspace access not found"),
	// Target arrives in the body (POST) or filter[project][id] (GET); both handlers
	// call AuthorizeBodyResolvedOrg themselves (#806).
	"/api/v2/team-projects":     agnostic(),
	"/api/v2/team-projects/:id": teamRow("id", rTeamProjectAccess, recordTeamProjectAccess, "Team project access not found"),

	// --- runs ---
	// POST /runs carries the workspace in the body, which the wall cannot read, so the
	// handler owes the check instead: RunHandlerV2.Create calls AuthorizeBodyResolvedOrg
	// before its RBAC checks. "validated by handler" used to be aspirational here - the
	// handler authorized only the key OWNER's RBAC, so an org-bound token reached every
	// org its owner belonged to (#806). Do not drop that call.
	"/api/v2/runs":                           agnostic(),
	"/api/v2/runs/:id":                       resource("id", rRun),
	"/api/v2/work-items/:id":                 resource("id", rWorkItem),
	"/api/v2/runs/:id/placement":             resource("id", rRun),
	"/api/v2/runs/:id/provider-lock":         resource("id", rRun),
	"/api/v2/runs/:id/plan":                  resource("id", rRun),
	"/api/v2/runs/:id/task-stages":           resource("id", rRun),
	"/api/v2/runs/:id/outputs":               resource("id", rRun),
	"/api/v2/runs/:id/logs":                  resource("id", rRun),
	"/api/v2/runs/:id/logs/plan":             resource("id", rRun),
	"/api/v2/runs/:id/run-events":            resource("id", rRun),
	"/api/v2/runs/:id/logs/apply":            resource("id", rRun),
	"/api/v2/runs/:id/diagnostics/:phase":    resource("id", rRun),
	"/api/v2/runs/:id/logs/plan/:token":      resource("id", rRun),
	"/api/v2/runs/:id/logs/apply/:token":     resource("id", rRun),
	"/api/v2/runs/:id/actions/apply":         resource("id", rRun),
	"/api/v2/runs/:id/actions/cancel":        resource("id", rRun),
	"/api/v2/runs/:id/actions/discard":       resource("id", rRun),
	"/api/v2/runs/:id/actions/force-cancel":  resource("id", rRun),
	"/api/v2/runs/:id/actions/force-execute": resource("id", rRun),
	"/api/v2/plans/:id":                      resource("id", rRun),
	"/api/v2/plans/:id/changes":              resource("id", rRun),
	"/api/v2/assessment-results/:id":         resource("id", rRun),
	"/api/v2/applies/:id":                    resource("id", rRun),
	"/api/v2/organizations/:name/runs":       orgByName(),
	"/api/v2/organizations/:name/runs/queue": orgByName(),

	// --- configuration versions ---
	"/api/v2/configuration-versions/:id": resource("id", rConfigVersion),

	// --- state versions (by id) ---
	"/api/v2/state-versions/:id":          resource("id", rStateVersion),
	"/api/v2/state-versions/:id/download": resource("id", rStateVersion),
	"/api/v2/state-versions/:id/outputs":  resource("id", rStateVersion),
	// The handler resolves the workspace and answers every refusal as an unknown ID: the wall would
	// tell another organization's kept state (403) from one that does not exist (404).
	"/api/v2/kept-states/:id":           agnostic(),
	"/api/v2/kept-states/:id/download":  agnostic(),
	"/api/v2/state-version-outputs/:id": resource("id", rStateVersionOutput),

	// --- variable sets ---
	"/api/v2/organizations/:name/varsets":                                     orgByName(),
	"/api/v2/organizations/:name/varsets/:id":                                 orgByName(),
	"/api/v2/organizations/:name/varsets/:id/relationships/workspaces":        orgByName(),
	"/api/v2/organizations/:name/varsets/:id/relationships/projects":          orgByName(),
	"/api/v2/organizations/:name/varsets/:id/relationships/vars":              orgByName(),
	"/api/v2/organizations/:name/varsets/:id/relationships/vars/:variable_id": orgByName(),
	"/api/v2/organizations/:name/git-credentials":                             orgByName(),
	"/api/v2/git-credentials/:id":                                             resource("id", rGitCredential),
	"/api/v2/git-credentials/:id/relationships/workspaces":                    resource("id", rGitCredential),
	"/api/v2/git-credentials/:id/relationships/projects":                      resource("id", rGitCredential),
	"/api/v2/organizations/:name/ssh-keys":                                    orgByName(),
	"/api/v2/ssh-keys/:id":                                                    resource("id", rGitCredential),
	"/api/v2/varsets/:id":                                                     varset(),
	"/api/v2/varsets/:id/relationships/workspaces":                            varset(),
	"/api/v2/varsets/:id/relationships/projects":                              varset(),
	"/api/v2/varsets/:id/relationships/vars":                                  varset(),
	"/api/v2/varsets/:id/relationships/vars/:variable_id":                     varset(),

	// --- VCS connections ---
	"/api/v2/organizations/:name/vcs-connections/actions/scan-host-keys":                          orgByName(),
	"/api/v2/organizations/:name/vcs-connections":                                                 orgByName(),
	"/api/v2/organizations/:name/vcs-connections/github/available-installations":                  orgByName(),
	"/api/v2/organizations/:name/vcs-connections/github/install":                                  orgByName(),
	"/api/v2/organizations/:name/vcs-connections/github/installations/:installation_id":           orgByName(),
	"/api/v2/organizations/:name/vcs-connections/github/installations/:installation_id/authorize": orgByName(),
	"/api/v2/organizations/:name/vcs-connections/azure-devops/install":                            orgByName(),
	// The organization is in the signed state, not the URL: CompleteAzureDevOpsInstallation holds
	// the token to it with AuthorizeTokenOrgAdmin and then asks for manage-vcs-settings.
	"/api/v2/vcs-connections/azure-devops/callback":                         agnostic(),
	"/api/v2/vcs-connections/:id/branches":                                  vcsConnection(),
	"/api/v2/vcs-connections/:id/actions/activate-key":                      vcsConnection(),
	"/api/v2/vcs-connections/:id/actions/test":                              vcsConnection(),
	"/api/v2/vcs-connections/:id":                                           vcsConnection(),
	"/api/v2/vcs-connections/:id/relationships/allowed-projects":            vcsConnection(),
	"/api/v2/vcs-connections/:id/health":                                    vcsConnection(),
	"/api/v2/vcs-connections/:id/poll-states":                               vcsConnection(),
	"/api/v2/vcs-connections/:id/repositories":                              vcsConnection(),
	"/api/v2/vcs-connections/:id/projects":                                  vcsConnection(),
	"/api/v2/vcs-connections/:id/repositories/:owner/:repo/branches":        vcsConnection(),
	"/api/v2/vcs-connections/:id/repositories/:owner/:repo/contents/*path":  vcsConnection(),
	"/api/v2/vcs-connections/:id/repositories/:owner/:repo/yaml-files":      vcsConnection(),
	"/api/v2/vcs-connections/:id/repositories/:owner/:repo/inventory-files": vcsConnection(),

	// --- registry: modules / providers / gpg keys (all org-in-URL) ---
	"/api/v2/organizations/:name/registry/modules":                                                                        orgByName(),
	"/api/v2/organizations/:name/registry/modules/:module_name/:provider":                                                 orgByName(),
	"/api/v2/organizations/:name/registry/modules/:module_name/:provider/versions":                                        orgByName(),
	"/api/v2/organizations/:name/registry/modules/:module_name/:provider/versions/:version":                               orgByName(),
	"/api/v2/organizations/:name/registry-providers":                                                                      orgByName(),
	"/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name":                             orgByName(),
	"/api/v2/organizations/:name/registry/storage":                                                                        orgByName(),
	"/api/v2/organizations/:name/storage":                                                                                 orgByName(),
	"/api/v2/organizations/:name/storage/actions/measure":                                                                 orgByName(),
	"/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions":                    orgByName(),
	"/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version":           orgByName(),
	"/api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms": orgByName(),
	"/api/v2/registry-providers/:id":                                                                                      resource("id", rRegistryProvider),

	// --- runner agent control plane (api-key auth from runner agents) ---
	// These routes carry their own enforcement (AUD-001): /register requires an
	// org-scoped runner:register key, and every other route runs behind
	// middleware.RunnerAuth, which authenticates the caller as one specific runner
	// (via its runner-scoped token) and rejects JWT/browser identities. The handlers
	// then bind each job to the runner's org/pool/assignment, so the wall treats
	// them as agnostic - org resolution happens against the runner identity.
	// Queue depth for the Kubernetes runner operator's KEDA scaler. Agnostic for the
	// same reason as /runner/register: the caller presents an org-scoped
	// runner:register key, which grants no coarse read level, so the wall's
	// scope-vs-method check would deny the GET before the handler ran. The handler
	// does the org enforcement itself - it resolves the pool, requires
	// runner:register on THAT pool's organization, honours agent-token pool binding,
	// and otherwise falls back to manage-agent-pools RBAC.
	"/api/v2/agent-pools/:id/queue-depth": handlerScopedRoute(),
	// The pool's operator credential mints its JIT token; the handler binds it to the pool, never
	// falling back to the key owner's RBAC (#933, D11).
	"/api/v2/agent-pools/:id/jit-token":              handlerScopedRoute(),
	"/api/v2/runner/register":                        agnostic(),
	"/api/v2/runner/heartbeat":                       agnostic(),
	"/api/v2/runner/deregister":                      agnostic(),
	"/api/v2/runner/jobs/:id/start":                  agnostic(),
	"/api/v2/runner/jobs/:id/token":                  agnostic(),
	"/api/v2/runner/jobs/:id/plan":                   agnostic(),
	"/api/v2/runner/jobs/:id/plan-modules":           agnostic(),
	"/api/v2/runner/jobs/:id/blob/*name":             agnostic(),
	"/api/v2/runner/jobs/:id/output":                 agnostic(),
	"/api/v2/runner/jobs/:id/complete":               agnostic(),
	"/api/v2/runner/jobs/:id/kept-state":             agnostic(),
	"/api/v2/runner/jobs/:id/state":                  agnostic(),
	"/api/v2/runner/jobs/:id/admit-mutation":         agnostic(),
	"/api/v2/runner/jobs/:id/git-credential":         agnostic(),
	"/api/v2/runner/jobs/:id/reattach":               agnostic(),
	"/api/v2/runner/jobs/:id/settle-failure":         agnostic(),
	"/api/v2/runner/jobs/:id/artifacts":              agnostic(),
	"/api/v2/runner/jobs/:id/status":                 agnostic(),
	"/api/v2/runner/queue-depth":                     agnostic(),
	"/api/v2/runner/work-items/:id/submodule-tokens": agnostic(),
	"/api/v2/runner/drain":                           agnostic(),
	// The cache routes bind the organization themselves: a customer launcher's own, or one whose
	// work a hosted launcher holds (#933, D7).
	"/api/v2/runner/cache/:kind/:sha256": agnostic(),
	// A promotion is settled only by the runner it was handed to (#933, D7).
	"/api/v2/runner/cache/promotions/:id/drop": agnostic(),
	// A pull credential is served only to the launcher holding the job's admitted current attempt,
	// for the image recorded at admission (#1276, D4).
	"/api/v2/runner/jobs/:id/pull-credential": agnostic(),
	// Playbook preparation for self-hosted Ansible agents: the job-event channel and the
	// cached-snapshot download. Same reasoning as artifacts/output above: RunnerAuth
	// admits only a runner-scoped token and the handler binds the job to that runner.
	"/api/v2/runner/jobs/:id/events":            agnostic(),
	"/api/v2/runner/jobs/:id/playbook-snapshot": agnostic(),
	"/api/v2/runner/jobs/:id/snapshot":          agnostic(),

	// --- ansible: inventories ---
	"/api/v2/organizations/:name/ansible/inventories":                 orgByName(),
	"/api/v2/ansible/inventories/:id":                                 resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/launch-pools":                    resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/actions/sync":                    resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/ini":                             resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/json":                            resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/hosts":                           resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/groups":                          resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/sources":                         resource("id", rAnsibleInventory),
	"/api/v2/ansible/hosts/:id":                                       resource("id", rAnsibleHost),
	"/api/v2/ansible/groups/:id":                                      resource("id", rAnsibleGroup),
	"/api/v2/ansible/inventory-sources/:source_id":                    resource("source_id", rAnsibleInventorySource),
	"/api/v2/ansible/inventory-sources/:source_id/effective-settings": resource("source_id", rAnsibleInventorySource),
	"/api/v2/ansible/inventories/:id/effective-settings":              resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventory-sources/:source_id/actions/sync":       resource("source_id", rAnsibleInventorySource),

	// --- ansible: credentials ---
	"/api/v2/organizations/:name/ansible/credentials":      orgByName(),
	"/api/v2/ansible/credentials/:id":                      resource("id", rAnsibleCredential),
	"/api/v2/organizations/:name/ansible/credential-types": orgByName(),
	"/api/v2/ansible/credential-types/:id":                 resource("id", rAnsibleCredentialType),

	// --- ansible: org-wall gap closure (#615) - routes added without
	// classification; the fail-closed wall 403'd every api-key token here. ---
	"/api/v2/organizations/:name/ansible/adhoc-modules":                           orgByName(),
	"/api/v2/organizations/:name/ansible/vcs-playbook-files":                      orgByName(),
	"/api/v2/organizations/:name/ansible/playbooks/actions/bulk-import":           orgByName(),
	"/api/v2/organizations/:name/ansible/playbooks/actions/find-or-create":        orgByName(),
	"/api/v2/organizations/:name/ansible/notification-templates":                  orgByName(),
	"/api/v2/organizations/:name/ansible/notification-attachments":                orgByName(),
	"/api/v2/organizations/:name/ansible/notification-attachments/:attachment_id": orgByName(),
	"/api/v2/ansible/notification-templates/:id":                                  resource("id", rAnsibleNotifTemplate),
	"/api/v2/ansible/notification-templates/:id/test":                             resource("id", rAnsibleNotifTemplate),
	"/api/v2/ansible/hosts/:id/groups/:group_id":                                  resource("id", rAnsibleHost),
	"/api/v2/ansible/inventories/:id/syncs":                                       resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventories/:id/actions/run-command":                         resource("id", rAnsibleInventory),
	"/api/v2/ansible/inventory-syncs/:sync_id":                                    resource("sync_id", rAnsibleInventorySync),
	"/api/v2/ansible/job-templates/:id/access":                                    resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/notifications":                             resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/credentials":                               resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/credentials/:credential_id":                resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/workflows/:id/jobs":                                          resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflows/:id/launch":                                        resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflow-jobs/:id":                                           resource("id", rAnsibleWorkflowJob),
	"/api/v2/ansible/workflow-jobs/:id/actions/cancel":                            resource("id", rAnsibleWorkflowJob),
	"/api/v2/ansible/workflow-jobs/:id/actions/relaunch":                          resource("id", rAnsibleWorkflowJob),
	"/api/v2/ansible/workflow-node-jobs/:id/approve":                              resource("id", rAnsibleWorkflowNodeJob),
	"/api/v2/ansible/workflow-node-jobs/:id/deny":                                 resource("id", rAnsibleWorkflowNodeJob),

	// --- ansible: playbooks ---
	"/api/v2/organizations/:name/ansible/playbooks": orgByName(),
	"/api/v2/projects/:id/ansible/playbooks":        resource("id", rProject),
	"/api/v2/ansible/playbooks/:id":                 resource("id", rAnsiblePlaybook),
	"/api/v2/ansible/playbooks/:id/actions/sync":    resource("id", rAnsiblePlaybook),
	"/api/v2/ansible/playbooks/:id/source-status":   resource("id", rAnsiblePlaybook),
	"/api/v2/ansible/playbooks/:id/snapshot-file":   resource("id", rAnsiblePlaybook),

	// --- ansible: job templates ---
	"/api/v2/organizations/:name/ansible/job-templates":     orgByName(),
	"/api/v2/projects/:id/ansible/job-templates":            resource("id", rProject),
	"/api/v2/projects/:id/ansible/launch-pools":             resource("id", rProject),
	"/api/v2/ansible/job-templates/:id":                     resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/effective-settings":  resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/effective-variables": resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/launch":              resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/variable-sets":       resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/vars":                resource("id", rAnsibleJobTemplate),
	"/api/v2/ansible/job-templates/:id/vars/:variable_id":   resource("variable_id", rAnsibleJobTemplateVar),

	// --- ansible: jobs ---
	"/api/v2/organizations/:name/ansible/jobs":       orgByName(),
	"/api/v2/organizations/:name/ansible/jobs/queue": orgByName(),
	"/api/v2/projects/:id/ansible/jobs":              resource("id", rProject),
	"/api/v2/ansible/jobs/:id":                       resource("id", rAnsibleJob),
	"/api/v2/ansible/jobs/:id/actions/cancel":        resource("id", rAnsibleJob),
	"/api/v2/ansible/jobs/:id/actions/relaunch":      resource("id", rAnsibleJob),
	"/api/v2/ansible/jobs/:id/events":                resource("id", rAnsibleJob),
	"/api/v2/ansible/jobs/:id/output":                resource("id", rAnsibleJob),
	"/api/v2/ansible/jobs/:id/collections":           resource("id", rAnsibleJob),

	// --- ansible: schedules ---
	"/api/v2/organizations/:name/ansible/schedules":               orgByName(),
	"/api/v2/organizations/:name/ansible/schedules/upcoming-runs": orgByName(),
	"/api/v2/organizations/:name/ansible/schedules/preview":       orgByName(),
	"/api/v2/ansible/schedules/:schedule_id":                      resource("schedule_id", rAnsibleSchedule),
	"/api/v2/ansible/schedules/:schedule_id/upcoming-runs":        resource("schedule_id", rAnsibleSchedule),
	"/api/v2/ansible/schedules/:schedule_id/actions/enable":       resource("schedule_id", rAnsibleSchedule),
	"/api/v2/ansible/schedules/:schedule_id/actions/disable":      resource("schedule_id", rAnsibleSchedule),
	"/api/v2/ansible/schedules/:schedule_id/actions/run-now":      resource("schedule_id", rAnsibleSchedule),

	// --- ansible: collections (global) ---
	"/api/v2/ansible/collections/pre-installed": agnostic(),
	"/api/v2/ansible/collections/search":        agnostic(),

	// --- ansible: workflows ---
	"/api/v2/organizations/:name/ansible/workflows": orgByName(),
	"/api/v2/ansible/workflows/:id":                 resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflows/:id/graph":           resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflows/:id/nodes":           resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflows/:id/edges":           resource("id", rAnsibleWorkflow),
	"/api/v2/ansible/workflow-nodes/:id":            resource("id", rAnsibleWorkflowNode),
	"/api/v2/ansible/workflow-edges/:id":            resource("id", rAnsibleWorkflowEdge),
}

// orgListCreate covers GET/POST /api/v2/organizations. Listing returns only
// the caller's orgs (filtered downstream) and creation is isolation-neutral
// (the creator becomes owner of a brand-new org), so neither has a target
// org for the wall to compare against.
// orgListCreate: GET (list) is agnostic - the handler itself narrows an org-bound token's list to
// its bound org. POST (create) is a user-token capability (matching TFE), so mutations are denied
// to org-bound tokens.
func orgListCreate() routeEntry { return routeEntry{agnostic: true, userBoundMutations: true} }

// WallClassified reports whether a gin route pattern is classified in the
// org-resolution wall registry. Exported for the registry-completeness test
// (routes package), which walks the real engine's routes and fails on any
// walled /api/v2 route missing from the registry - the fail-closed wall turns
// an unclassified route into a 403 for every api-key token (#615), so gaps
// must surface at test time, not in production automation.
func WallClassified(fullPath string) bool {
	_, ok := wallRegistry[fullPath]
	return ok
}

// WallClass reports how a gin route pattern is classified in the org-resolution wall:
// "agnostic", "org-by-name", "resource:<param>", or "" when it is not classified. Exported for
// the parity tests that hold a spec's route table to the registry (the D15 table of #933).
func WallClass(fullPath string) string {
	entry, ok := wallRegistry[fullPath]
	switch {
	case !ok:
		return ""
	case entry.agnostic:
		return "agnostic"
	case entry.orgNameParam != "":
		return "org-by-name"
	default:
		return "resource:" + entry.param
	}
}
