// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

const inventoryInputsChangedDetail = "The inputs of the inventory were changed while the job was launched. Launch it again."

// launchAccepted answers a launch's service error the same way on every launch endpoint (#1376): a
// pool the launch may not use, a referent of another organization or another refused input is 400
// with the service's sentence. An identity binding the pool does not offer and an extra-vars value
// outside the JSONB range are 422. A disabled template, one whose playbook belongs to another project, one edited
// during the launch and a relaunch of a provisioning callback's job are 409, a project or organization that is being
// deleted or was deleted is 409 or 404 (answeredDeletedParent), and anything else
// is logged and answered with failure. It returns true when err is nil.
func launchAccepted(c *gin.Context, err error, failure string) bool {
	switch {
	case err == nil:
		return true
	case writeExtraVarsNotStorable(c, err):
	case errors.Is(err, ansible.ErrIdentityNotOffered):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
	case errors.Is(err, ansible.ErrPoolNotFound), errors.Is(err, ansible.ErrPoolNotUsable), errors.Is(err, ansible.ErrInvalidInput):
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
	case errors.Is(err, ansible.ErrTemplateDisabled):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Job template is disabled")
	case errors.Is(err, ansible.ErrTemplatePlaybookProject):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", templatePlaybookProjectDetail)
	case errors.Is(err, ansible.ErrTemplateChanged):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", templateChangedDetail)
	case errors.Is(err, ansible.ErrInventoryInputsChanged):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", inventoryInputsChangedDetail)
	case errors.Is(err, ansible.ErrCallbackJobRelaunch):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", callbackJobRelaunchDetail)
	case errors.Is(err, ansible.ErrRunImageUnavailable):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", runImageUnavailableDetail)
	case errors.Is(err, ansible.ErrJobPlaybookDeleted):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", jobPlaybookDeletedDetail)
	case answeredDeletedParent(c, err):
	default:
		apierror.Internal(c, failure, err)
	}
	return false
}

// writeExtraVarsNotStorable answers a range refusal without exposing any variable values.
func writeExtraVarsNotStorable(c *gin.Context, err error) bool {
	if !errors.Is(err, models.ErrVariablesNotStorable) {
		return false
	}
	jsonapi.WriteAttributeError(c, "Unprocessable Entity", "extra-vars",
		"data.attributes.extra-vars holds a number outside the range the database can store")
	return true
}

// answeredProjectReferent describes the scope checked without looking up the refused reference.
func answeredProjectReferent(c *gin.Context, err error, projects *repository.ProjectRepository, permissions *rbac.Service, userID uuid.UUID, projectDescription string) bool {
	refusal, ok := errors.AsType[*ansible.ProjectReferentError](err)
	if !ok {
		return false
	}
	if refusal.Resource == "playbook" {
		projectDescription = "the template's project"
	}
	ctx := c.Request.Context()
	projectID := refusal.ProjectID
	readable, err := permissions.CheckResourcePermission(ctx, userID, rbac.ResourceTypeProject, projectID.String(), rbac.PermissionProjectRead, &projectID)
	if err == nil && readable {
		if project, err := projects.WithContext(ctx).GetByID(projectID); err == nil {
			projectDescription = fmt.Sprintf("project %q", project.Name)
		}
	}
	detail := refusal.Error() + " in " + projectDescription
	if refusal.Resource == "credential" {
		detail = "credential not found among the credentials of the organization or of " + projectDescription
	}
	jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, detail)
	return true
}

// answeredDeletedParent answers 409 when err refuses a sync or capture because its project or organization
// is being deleted, which can still be refused, and 404 naming what is gone when that, or what was to be
// synced, was deleted. It reports false, and writes nothing, for any other error.
func answeredDeletedParent(c *gin.Context, err error) bool {
	var gone *repository.WorkItemGoneError
	switch {
	case errors.As(err, &gone):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The "+gone.Resource+" was deleted")
	case errors.Is(err, repository.ErrWorkItemParentDeleting):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The project or organization is being deleted. Try again if it still exists afterwards.")
	case errors.Is(err, repository.ErrWorkItemParentGone):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The project or organization was deleted")
	default:
		return false
	}
	return true
}

const (
	callbackJobRelaunchDetail = "A provisioning callback's job cannot be relaunched. The host calls again, or launch the template."
	// runImageUnavailableDetail answers a relaunch that cannot repeat the original's run image.
	runImageUnavailableDetail = "Cannot relaunch job: the run image it was launched with no longer exists, or its project may no longer use it. " +
		"Launch the job template, or start a new job, to run with the current run image."
)

// attributePointer points at an attribute of the request's document.
func attributePointer(field string) string { return "/data/attributes/" + field }

// answeredRefusedFields answers 400 when err refuses values of fields: one error for each, whose source
// points at the member of the request that holds it, so a form shows it there. pointer is empty for a
// value the request did not send. It reports false, and writes
// nothing, for nil and for an error that is about no field.
func answeredRefusedFields(c *gin.Context, err error, pointer func(field string) string) bool {
	refused := ansible.RefusedFields(err)
	if len(refused) == 0 {
		return false
	}
	details := make([]jsonapi.PointedDetail, len(refused))
	for i, field := range refused {
		details[i] = jsonapi.PointedDetail{Pointer: pointer(field.Field), Detail: field.Detail}
	}
	jsonapi.WritePointedErrors(c, http.StatusBadRequest, jsonapi.TitleBadRequest, details...)
	return true
}

// freshLaunchRefused answers 403 when the service refused a fresh launch whose capture the caller may
// not publish (#725). pointer is the member of the request that asked for it, empty for a relaunch.
func freshLaunchRefused(c *gin.Context, err error, pointer string) bool {
	if !errors.Is(err, ansible.ErrFreshLaunchNeedsSync) {
		return false
	}
	jsonapi.WritePointedErrors(c, http.StatusForbidden, jsonapi.TitleForbidden, jsonapi.PointedDetail{
		Pointer: pointer,
		Detail:  "Running this playbook fresh publishes a new snapshot for its cached jobs, which needs permission to sync the playbook",
	})
	return true
}

// notPromptedDetail is the sentence of an ErrNotPrompted refusal without what its callers wrapped
// around it. The sentence names fields, variables and flags, never a value.
func notPromptedDetail(err error) string {
	for inner := errors.Unwrap(err); inner != nil; inner = errors.Unwrap(err) {
		err = inner
	}
	return err.Error()
}

// templatePlaybookProjectDetail names neither the playbook nor its project, which the caller may not
// be able to read.
const templatePlaybookProjectDetail = "The job template's playbook belongs to another project. Choose a playbook of the template's project."

// templateChangedDetail tells the caller that sending the launch again decides it anew.
const templateChangedDetail = "The job template was changed while the job was launched. No job was started. Launch it again."

// launchRefusalIsSafeToEcho reports whether err is a launch refusal whose sentence names only the
// pool, the project, the identity binding or the template's state, so a caller holding only a
// template's key may read it (#1376).
func launchRefusalIsSafeToEcho(err error) bool {
	return errors.Is(err, ansible.ErrIdentityNotOffered) || errors.Is(err, ansible.ErrPoolNotFound) ||
		errors.Is(err, ansible.ErrPoolNotUsable) || errors.Is(err, ansible.ErrTemplateDisabled) ||
		errors.Is(err, ansible.ErrTemplatePlaybookProject) || errors.Is(err, ansible.ErrTemplateChanged) ||
		errors.Is(err, repository.ErrWorkItemParentDeleting) || errors.Is(err, repository.ErrWorkItemParentGone)
}

// unreadMember names the first member of data.attributes or data.relationships in raw that the
// launch does not read, or returns "" when there is none (#1376). A launch body is a closed set: a
// misspelled mode such as job_type would otherwise be dropped and the job run for real. A present,
// non-null attributes or relationships member that is not an object is named too, as
// data.attributes or data.relationships: skipping the check for it would let such a body through
// with its attributes unread. A body that is not a JSON object is left to the decoder that follows.
func unreadMember(raw []byte, attributes, relationships []string) string {
	var doc struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Data == nil {
		return ""
	}
	// The decoder that follows matches member names as encoding/json does, case-insensitively, so
	// every key that names attributes or relationships in any case is checked.
	for _, key := range sortedKeys(doc.Data) {
		var name string
		var read []string
		switch {
		case strings.EqualFold(key, "attributes"):
			name, read = "attributes", attributes
		case strings.EqualFold(key, "relationships"):
			name, read = "relationships", relationships
		default:
			continue
		}
		member := doc.Data[key]
		if string(member) == "null" {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(member, &fields) != nil {
			return "data." + name
		}
		for _, field := range sortedKeys(fields) {
			if !slices.Contains(read, field) {
				return "data." + name + "." + field
			}
		}
	}
	return ""
}

func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// writeUnreadMember answers a body with a member the launch does not read.
func writeUnreadMember(c *gin.Context, member string, read []string) {
	if member == "data.attributes" || member == "data.relationships" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, member+" must be an object")
		return
	}
	jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest,
		fmt.Sprintf("%s is not a member this launch reads; it reads %v", member, read))
}
