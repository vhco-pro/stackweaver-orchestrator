// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package audit

import (
	"github.com/google/uuid"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
)

// Scope is where an event of a handler writer belongs: the identities the writer resolved before its
// change, never looked up after it.
type Scope struct {
	OrganizationID *uuid.UUID
	ProjectID      *uuid.UUID
	// WorkspaceID is the prefixed workspace ID (ws-...); it is stored in details, as today, because
	// the workspace_id column holds UUIDs.
	WorkspaceID *string
}

// ResourceEvent is the create, update or delete of an organization, project or workspace, with the
// detail keys activity.Service always stored: resource_name, resource_id, the changed attributes and,
// for a workspace, workspace_id. The legacy resource_id column stays null for these events.
func ResourceEvent(action, resourceType, resourceID, resourceName string, changes map[string]any, scope Scope, meta coreaudit.Meta) coreaudit.Event {
	details := map[string]any{"resource_name": resourceName, "resource_id": resourceID}
	for k, v := range changes {
		details[k] = v
	}
	if scope.WorkspaceID != nil {
		details["workspace_id"] = *scope.WorkspaceID
	}
	ref := resourceID
	return coreaudit.Event{
		Action: action, ResourceType: resourceType, Category: coreaudit.CategoryResource,
		OrganizationID: scope.OrganizationID, ProjectID: scope.ProjectID,
		ResourceRef: &ref, Details: details, Meta: meta,
	}
}

// WorkspaceMoveEvent records the new project scope and the safe consequences of the move and workspace edits.
func WorkspaceMoveEvent(workspaceID, workspaceName string, organizationID, sourceID, destinationID uuid.UUID, changes map[string]any, consequences any, meta coreaudit.Meta) coreaudit.Event {
	event := ResourceEvent("move", "workspace", workspaceID, workspaceName, changes, Scope{OrganizationID: &organizationID, ProjectID: &destinationID, WorkspaceID: &workspaceID}, meta)
	event.Details["source-project-id"] = sourceID
	event.Details["destination-project-id"] = destinationID
	event.Details["consequences"] = consequences
	return event
}

// APIKeyEvent is the create or delete of a legacy API key: the key's ID in the legacy resource_id
// column and its name under key_name, as activity.Service always stored them.
func APIKeyEvent(action string, keyID uuid.UUID, keyName string, scope Scope, meta coreaudit.Meta) coreaudit.Event {
	id := keyID.String()
	return coreaudit.Event{
		Action: action, ResourceType: "api_key", Category: coreaudit.CategoryResource,
		OrganizationID: scope.OrganizationID, ProjectID: scope.ProjectID,
		ResourceID: &id, ResourceRef: &id, Details: map[string]any{"key_name": keyName}, Meta: meta,
	}
}
