// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// ScheduleHandler handles schedule API requests
type ScheduleHandler struct {
	schedulerService *ansible.SchedulerService
	orgRepo          *repository.OrganizationRepository
	authService      *auth.Service
	rbacService      *rbac.Service

	// afterRunNow, when set by a test, runs between the Run now service call and the response.
	afterRunNow func()
}

// scheduleTypes are the schedule-type values this API accepts, listed in the schedule list's meta
// so a client can offer exactly these (#1112: the UI's detection signal for inventory_sync).
var scheduleTypes = []models.ScheduleType{
	models.ScheduleTypeJobTemplate, models.ScheduleTypeInventorySource, models.ScheduleTypePlaybookSync,
	models.ScheduleTypeWorkflow, models.ScheduleTypeInventorySync,
}

// schedulePatchAttributes are the attributes a schedule PATCH accepts, listed in the schedule
// list's meta so a client edits only what this API writes (the Schedules spec, Runtime detection).
var schedulePatchAttributes = []string{
	"name", "description", "cron-expression", "timezone", "config", "start-date-time", "end-date-time",
	"misfire-grace",
}

// scheduleListMeta is the schedule list's meta: the page, the accepted schedule types and the
// attributes a PATCH accepts.
type scheduleListMeta struct {
	jsonapi.PaginationMeta
	ScheduleTypes   []models.ScheduleType `json:"schedule-types"`
	PatchAttributes []string              `json:"schedule-patch-attributes"`
	// ScheduleCreateAttributes lists the optional create attributes this API accepts, so a client
	// can tell it from an older API that ignores them (#1324).
	ScheduleCreateAttributes []string `json:"schedule-create-attributes"`
}

// scheduleCreateAttributes are the optional create attributes the list meta advertises.
var scheduleCreateAttributes = []string{"status", "misfire-grace"}

// errTypeAndTargetFixed is the PATCH answer for a document that names the type or a target.
const errTypeAndTargetFixed = "a schedule's type and target cannot change"

// fixedScheduleFields is what a PATCH may not send, null included: the type, every target
// attribute and the inventory relationship. UpdateScheduleRequest does not bind them, so the raw
// body is read for their presence.
type fixedScheduleFields struct {
	Data struct {
		Attributes    map[string]json.RawMessage `json:"attributes"`
		Relationships map[string]json.RawMessage `json:"relationships"`
	} `json:"data"`
}

// sendsTypeOrTarget reports whether a PATCH body names the schedule's type or a target.
func sendsTypeOrTarget(body []byte) bool {
	var doc fixedScheduleFields
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	for _, key := range []string{"schedule-type", "job-template-id", "inventory-source-id", "playbook-id", "workflow-id", "inventory-id"} {
		if _, ok := doc.Data.Attributes[key]; ok {
			return true
		}
	}
	_, ok := doc.Data.Relationships["inventory"]
	return ok
}

// NewScheduleHandler creates a new schedule handler
func NewScheduleHandler(schedulerService *ansible.SchedulerService, orgRepo *repository.OrganizationRepository, authService *auth.Service, rbacService *rbac.Service) *ScheduleHandler {
	return &ScheduleHandler{
		schedulerService: schedulerService,
		orgRepo:          orgRepo,
		authService:      authService,
		rbacService:      rbacService,
	}
}

// configPointer points at a launch value of a schedule's config, whose keys are in snake_case.
func configPointer(field string) string {
	return attributePointer("config/" + strings.ReplaceAll(field, "-", "_"))
}

func writeScheduleExtraVarsNotStorable(c *gin.Context, err error) bool {
	if !errors.Is(err, models.ErrVariablesNotStorable) {
		return false
	}
	jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Unprocessable Entity", jsonapi.PointedDetail{
		Pointer: configPointer("extra_vars"),
		Detail:  "data.attributes.config.extra_vars holds a number outside the range the database can store",
	})
	return true
}

// CreateScheduleRequest represents the request to create a schedule (JSON:API format)
type CreateScheduleRequest struct {
	Data struct {
		Type       string `json:"type" binding:"required"` // Must be "schedules"
		Attributes struct {
			Name         string              `json:"name" binding:"required,min=1,max=255"`
			Description  string              `json:"description"`
			ScheduleType models.ScheduleType `json:"schedule-type" binding:"required,oneof=job_template inventory_source playbook_sync workflow inventory_sync"`
			// The targets are pointers so that null (absent) and "" (sent) differ: an inventory_sync
			// schedule refuses any other target that was sent, an empty one included (#1112).
			JobTemplateID     *string               `json:"job-template-id"`
			InventorySourceID *string               `json:"inventory-source-id"`
			PlaybookID        *string               `json:"playbook-id"`
			WorkflowID        *string               `json:"workflow-id"`
			InventoryID       *string               `json:"inventory-id"`
			CronExpression    string                `json:"cron-expression" binding:"required"`
			Timezone          string                `json:"timezone" binding:"required"`
			StartDateTime     string                `json:"start-date-time"`
			EndDateTime       string                `json:"end-date-time"`
			Config            models.ScheduleConfig `json:"config"`
			// Status is enabled (the default when absent) or disabled: a schedule created
			// disabled is stored so in the same insert and never fires until enabled (#1324).
			Status *string `json:"status"`
			// MisfireGrace is how many seconds late the scheduler may reach an occurrence and still
			// launch it: 3600 when absent or null, 0 for no limit, otherwise 60 to 604800.
			MisfireGrace misfireGrace `json:"misfire-grace"`
		} `json:"attributes" binding:"required"`
	} `json:"data" binding:"required"`
}

// schedulesType is the JSON:API resource type the schedule request documents carry.
const schedulesType = "schedules"

// UpdateScheduleRequest is the schedule update document (#858, D5): the attributes are spelled
// as the schedule resource spells them, and each is a pointer so that an omitted attribute is
// left as it is.
type UpdateScheduleRequest struct {
	Data *struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name           *string                `json:"name"`
			Description    *string                `json:"description"`
			CronExpression *string                `json:"cron-expression"`
			Timezone       *string                `json:"timezone"`
			Config         *models.ScheduleConfig `json:"config"`
			// An omitted date is left as it is, null clears it, an RFC 3339 string sets it.
			StartDateTime jsonapi.Nullable[string] `json:"start-date-time"`
			EndDateTime   jsonapi.Nullable[string] `json:"end-date-time"`
			// An omitted limit is left as it is, null puts back the default of 3600 seconds.
			MisfireGrace misfireGrace `json:"misfire-grace"`
		} `json:"attributes"`
	} `json:"data" binding:"required"`
}

// optionalTime reads a nullable PATCH date: an absent key leaves it, null clears it.
func optionalTime(name string, attr jsonapi.Nullable[string]) (ansible.OptionalTime, error) {
	if !attr.Present {
		return ansible.OptionalTime{}, nil
	}
	if attr.Null {
		return ansible.OptionalTime{Set: true}, nil
	}
	t, err := time.Parse(time.RFC3339, attr.Value)
	if err != nil {
		return ansible.OptionalTime{}, fmt.Errorf("%s must be an RFC 3339 time or null", name)
	}
	return ansible.OptionalTime{Set: true, Value: &t}, nil
}

// misfireGrace is the misfire-grace attribute of a write. It keeps the JSON as it was sent, so that a
// value that is no integer answers 422 at the attribute, as one out of range does.
type misfireGrace struct{ sent json.RawMessage }

// UnmarshalJSON keeps the value, which encoding/json has found to be well formed.
func (g *misfireGrace) UnmarshalJSON(data []byte) error {
	g.sent = bytes.Clone(data)
	return nil
}

// NullableElem describes the attribute to the OpenAPI document as a nullable integer.
func (misfireGrace) NullableElem() reflect.Type { return reflect.TypeFor[int]() }

// readMisfireGrace is the limit on lateness a write sent: the default for null, and nil when the
// attribute is absent. It reports false when it has answered 422 at the attribute, for a value that is
// no limit a schedule may have.
func readMisfireGrace(c *gin.Context, attr misfireGrace) (seconds *int, ok bool) {
	if attr.sent == nil {
		return nil, true
	}
	seconds = new(models.DefaultMisfireGraceSeconds)
	if err := json.Unmarshal(attr.sent, seconds); err != nil { // null leaves the default
		*seconds = -1 // no number of seconds is no limit either, and is refused with the same sentence
	}
	if err := ansible.ValidateMisfireGrace(*seconds); err != nil {
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
			jsonapi.PointedDetail{Pointer: attributePointer("misfire-grace"), Detail: err.Error()})
		return nil, false
	}
	return seconds, true
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *UpdateScheduleRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// Create creates a new schedule
func (h *ScheduleHandler) Create(c *gin.Context) {
	var req CreateScheduleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Log request for debugging (remove in production)
	// logger.Debugf("CreateSchedule: Type=%s, Name=%s, ScheduleType=%s", req.Data.Type, req.Data.Attributes.Name, req.Data.Attributes.ScheduleType)

	// Validate JSON:API type
	if req.Data.Type != schedulesType {
		jsonapi.WriteWrongType(c, schedulesType, req.Data.Type)
		return
	}

	// Get organization by name from URL param
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	orgID := org.ID

	// RBAC: check org-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create schedules in this organization")
		return
	}

	grace, ok := readMisfireGrace(c, req.Data.Attributes.MisfireGrace)
	if !ok {
		return
	}

	// Parse target IDs based on type
	var jobTemplateID, inventorySourceID, playbookID, workflowID, inventoryID *uuid.UUID
	attrs := req.Data.Attributes

	switch attrs.ScheduleType {
	case models.ScheduleTypeJobTemplate:
		if deref(attrs.JobTemplateID) == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "job-template-id is required for job_template schedules")
			return
		}
		id, err := uuid.Parse(deref(attrs.JobTemplateID))
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job-template-id")
			return
		}
		jobTemplateID = &id

	case models.ScheduleTypeInventorySource:
		if deref(attrs.InventorySourceID) == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "inventory-source-id is required for inventory_source schedules")
			return
		}
		id, err := uuid.Parse(deref(attrs.InventorySourceID))
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory-source-id")
			return
		}
		inventorySourceID = &id

	case models.ScheduleTypePlaybookSync:
		if deref(attrs.PlaybookID) == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "playbook-id is required for playbook_sync schedules")
			return
		}
		id, err := uuid.Parse(deref(attrs.PlaybookID))
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook-id")
			return
		}
		playbookID = &id

	case models.ScheduleTypeWorkflow:
		if deref(attrs.WorkflowID) == "" {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "workflow-id is required for workflow schedules")
			return
		}
		id, err := uuid.Parse(deref(attrs.WorkflowID))
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow-id")
			return
		}
		workflowID = &id

	case models.ScheduleTypeInventorySync:
		// The service checks the inventory and that no other target was sent (#1112, Validation);
		// a target the caller sent under another key is passed on for it to refuse.
		ids := []*string{attrs.JobTemplateID, attrs.InventorySourceID, attrs.PlaybookID, attrs.WorkflowID}
		dst := []**uuid.UUID{&jobTemplateID, &inventorySourceID, &playbookID, &workflowID}
		for i, raw := range ids {
			if raw != nil {
				id := uuid.Nil
				if parsed, err := uuid.Parse(*raw); err == nil {
					id = parsed
				}
				*dst[i] = &id
			}
		}
		if deref(attrs.InventoryID) != "" {
			id, err := uuid.Parse(*attrs.InventoryID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory-id")
				return
			}
			inventoryID = &id
		}
	}

	// Parse optional date times
	var startDateTime, endDateTime *time.Time
	if attrs.StartDateTime != "" {
		startDT, err := time.Parse(time.RFC3339, attrs.StartDateTime)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid start-date-time format, must be RFC3339")
			return
		}
		startDateTime = &startDT
	}
	if attrs.EndDateTime != "" {
		endDT, err := time.Parse(time.RFC3339, attrs.EndDateTime)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid end-date-time format, must be RFC3339")
			return
		}
		endDateTime = &endDT
	}

	// Attribute the schedule to the authenticated user (already resolved for the
	// RBAC check above). The previous c.Get("user_id").(string) assertion
	// panicked: the auth middleware stores user_id as a uuid.UUID, not a string.
	createdBy := &user.ID

	status := models.ScheduleStatusEnabled
	if attrs.Status != nil {
		switch models.ScheduleStatus(*attrs.Status) {
		case models.ScheduleStatusEnabled, models.ScheduleStatusDisabled:
			status = models.ScheduleStatus(*attrs.Status)
		default:
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "status must be enabled or disabled")
			return
		}
	}

	// Ensure Config is not nil (default to empty map)
	config := attrs.Config
	if config == nil {
		config = make(models.ScheduleConfig)
	}

	schedule, err := h.schedulerService.CreateScheduleFor(c.Request.Context(), ansible.ScheduleSpec{
		OrganizationID: orgID, Name: attrs.Name, Description: attrs.Description, Type: attrs.ScheduleType,
		CronExpression: attrs.CronExpression, Timezone: attrs.Timezone,
		Target: ansible.ScheduleTarget{
			JobTemplateID: jobTemplateID, InventorySourceID: inventorySourceID,
			PlaybookID: playbookID, WorkflowID: workflowID, InventoryID: inventoryID,
		},
		Config: config, CreatedBy: createdBy, StartDateTime: startDateTime, EndDateTime: endDateTime,
		Status: status, MisfireGraceSeconds: grace,
	})
	// The service validates input before writing. Report extra vars outside the database range
	// at their field and preserve the existing 400 responses for other invalid input.
	if writeScheduleExtraVarsNotStorable(c, err) || answeredRefusedFields(c, err, configPointer) {
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to create schedule", err)
		return
	}

	h.writeScheduleDocument(c, user.ID, http.StatusCreated, schedule)
}

// deref is the string p points at, or "" for nil.
func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// formatScheduleResponse formats a schedule for JSON:API response. workflowRuns is whether the schedule
// launches a workflow whose runs the caller may read: without it a workflow schedule leaves out its last
// run and its last skip.
func formatScheduleResponse(schedule *models.AnsibleSchedule, workflowRuns bool) jsonapi.Resource[ScheduleAttributes] {
	// Ensure config is not nil for response
	config := schedule.Config
	if config == nil {
		config = make(models.ScheduleConfig)
	}

	attributes := ScheduleAttributes{
		Name:           schedule.Name,
		Description:    schedule.Description,
		ScheduleType:   schedule.Type,
		Status:         schedule.Status,
		CronExpression: schedule.CronExpression,
		Timezone:       schedule.Timezone,
		Config:         config,
		CreatedAt:      jsonapi.FormatTime(schedule.CreatedAt),
		UpdatedAt:      jsonapi.FormatTime(schedule.UpdatedAt),
		LastRunStatus:  schedule.LastRunStatus,
		LastRunError:   schedule.LastRunError,
		RunCount:       schedule.RunCount,
		MisfireGrace:   int(schedule.MisfireGrace().Seconds()),
	}
	if schedule.InventoryID != nil {
		attributes.InventoryID = schedule.InventoryID.String()
	}

	if schedule.StartDateTime != nil {
		attributes.StartDateTime = jsonapi.FormatTime(*schedule.StartDateTime)
	}
	if schedule.EndDateTime != nil {
		attributes.EndDateTime = jsonapi.FormatTime(*schedule.EndDateTime)
	}
	if schedule.NextRunAt != nil {
		attributes.NextRunAt = jsonapi.FormatTime(*schedule.NextRunAt)
	}
	if schedule.LastRunAt != nil {
		attributes.LastRunAt = jsonapi.FormatTime(*schedule.LastRunAt)
	}

	relationships := ScheduleRelationships{
		Organization: jsonapi.ToOne(schedule.OrganizationID.String(), "organizations"),
	}
	if schedule.JobTemplateID != nil {
		r := jsonapi.ToOne(schedule.JobTemplateID.String(), "ansible-job-templates")
		relationships.JobTemplate = &r
	}
	if schedule.InventorySourceID != nil {
		r := jsonapi.ToOne(schedule.InventorySourceID.String(), "ansible-inventory-sources")
		relationships.InventorySource = &r
	}
	if schedule.PlaybookID != nil {
		r := jsonapi.ToOne(schedule.PlaybookID.String(), "ansible-playbooks")
		relationships.Playbook = &r
	}
	if schedule.WorkflowID != nil {
		r := jsonapi.ToOne(schedule.WorkflowID.String(), "ansible-workflows")
		relationships.Workflow = &r
	}
	if schedule.InventoryID != nil {
		r := jsonapi.ToOne(schedule.InventoryID.String(), "ansible-inventories")
		relationships.Inventory = &r
	}
	if schedule.LastJobID != nil {
		r := jsonapi.ToOne(schedule.LastJobID.String(), "ansible-jobs")
		relationships.LastJob = &r
	}
	if schedule.LastWorkItemID != nil {
		r := jsonapi.ToOne(*schedule.LastWorkItemID, "work-items")
		relationships.LastWorkItem = &r
	}
	if workflowRuns {
		r := jsonapi.Relationship{}
		if schedule.LastWorkflowJobID != nil {
			r = jsonapi.ToOne(schedule.LastWorkflowJobID.String(), "ansible-workflow-jobs")
		}
		relationships.LastWorkflowJob = &r
	}
	if workflowRuns || schedule.Type != models.ScheduleTypeWorkflow {
		attributes.LastOccurrenceSkipped = &schedule.LastOccurrenceSkipped
		if schedule.LastSkippedAt != nil {
			attributes.LastSkippedAt, attributes.LastSkipReason = jsonapi.FormatTime(*schedule.LastSkippedAt), schedule.LastSkipReason
		}
	}
	if schedule.CreatedBy != nil {
		r := jsonapi.ToOne(schedule.CreatedBy.String(), "users")
		relationships.CreatedBy = &r
	}

	return jsonapi.Resource[ScheduleAttributes]{
		ID:            schedule.ID.String(),
		Type:          "schedules",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// Get retrieves a schedule by ID
func (h *ScheduleHandler) Get(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}

	// RBAC: check org-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, schedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, schedule.OrganizationID, "You do not have permission to view this schedule", "Schedule not found")
		return
	}

	h.writeScheduleDocument(c, user.ID, http.StatusOK, schedule)
}

// Update updates a schedule
func (h *ScheduleHandler) Update(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	// RBAC: fetch schedule and check org-level write permission
	existingSchedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, existingSchedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, existingSchedule.OrganizationID, "You do not have permission to update this schedule", "Schedule not found")
		return
	}

	// A schedule's type and target are fixed at create (#1112, Validation).
	body, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Failed to read the request body")
		return
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	if sendsTypeOrTarget(body) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", errTypeAndTargetFixed)
		return
	}

	var req UpdateScheduleRequest
	if !jsonapi.BindDocument(c, &req, schedulesType) {
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, existingSchedule.ID) {
		return
	}
	attrs := req.Data.Attributes

	if utf8.RuneCountInString(derefString(attrs.Name)) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}

	start, err := optionalTime("start-date-time", attrs.StartDateTime)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	end, err := optionalTime("end-date-time", attrs.EndDateTime)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	grace, ok := readMisfireGrace(c, attrs.MisfireGrace)
	if !ok {
		return
	}
	schedule, err := h.schedulerService.UpdateScheduleFields(id, ansible.ScheduleUpdate{
		Name: attrs.Name, Description: attrs.Description, CronExpression: attrs.CronExpression, Timezone: attrs.Timezone,
		Config: attrs.Config, StartDateTime: start, EndDateTime: end, MisfireGraceSeconds: grace,
	})
	if writeScheduleExtraVarsNotStorable(c, err) || answeredRefusedFields(c, err, configPointer) {
		return
	}
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to update schedule", err)
		return
	}

	h.writeScheduleDocument(c, user.ID, http.StatusOK, schedule)
}

// Delete deletes a schedule
func (h *ScheduleHandler) Delete(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	// RBAC: fetch schedule and check org-level write permission
	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, schedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, schedule.OrganizationID, "You do not have permission to delete this schedule", "Schedule not found")
		return
	}

	if err := h.schedulerService.DeleteSchedule(id); err != nil {
		apierror.Internal(c, "Failed to delete schedule", err)
		return
	}

	c.Status(http.StatusNoContent)
}

// Enable enables a schedule
func (h *ScheduleHandler) Enable(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	// RBAC: fetch schedule and check org-level write permission
	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, schedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, schedule.OrganizationID, "You do not have permission to enable this schedule", "Schedule not found")
		return
	}

	// Enabling launches nothing (a status change and a next-run calculation), so there is no
	// disabled-template conflict to answer here: that is run-now's. A schedule enabled on a
	// disabled template records a failed run at its next due time.
	// An inventory_sync schedule whose inventory is no longer eligible is the caller's to fix.
	enabled, err := h.schedulerService.EnableSchedule(id)
	if errors.Is(err, ansible.ErrInvalidInput) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to enable schedule", err)
		return
	}

	h.writeScheduleDocument(c, user.ID, http.StatusOK, enabled)
}

// Disable disables a schedule
func (h *ScheduleHandler) Disable(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	// RBAC: fetch schedule and check org-level write permission
	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, schedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, schedule.OrganizationID, "You do not have permission to disable this schedule", "Schedule not found")
		return
	}

	disabled, err := h.schedulerService.DisableSchedule(id)
	if err != nil {
		apierror.Internal(c, "Failed to disable schedule", err)
		return
	}

	h.writeScheduleDocument(c, user.ID, http.StatusOK, disabled)
}

// ListByOrganization lists schedules for an organization by name
func (h *ScheduleHandler) ListByOrganization(c *gin.Context) {
	// Get organization by name from URL param
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	orgID := org.ID

	// RBAC: check org-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list schedules in this organization")
		return
	}

	// page[number]/page[size], not limit/offset: every client builds the former (pageQuery in
	// frontend/src/api/ansible.ts), so reading the latter silently discarded the requested size
	// and applied this handler's own default of 20 instead. Parsed inline to match the sibling
	// Ansible handlers (groups.go, jobs.go) - the shared paginate() helper is unexported and
	// lives in the terraform package, so this one cannot reach it.
	// filter[job-template-id] narrows the list to one template's schedules, so the template page
	// reads them from every page. The name stays literal at the c.Query call, where the golden
	// harness records what a handler reads for the API reference.
	templateID, ok := optionalUUIDFilter(c, "filter[job-template-id]", c.Query("filter[job-template-id]"))
	if !ok {
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	// filter[inventory-source-id] narrows the list to one source's schedules (the Schedules spec);
	// the name stays literal at the c.Query call for the golden harness's parameter record.
	filter := repository.ScheduleListFilter{JobTemplateID: templateID}
	if filter.InventorySourceID, ok = optionalUUIDFilter(c, "filter[inventory-source-id]", c.Query("filter[inventory-source-id]")); !ok {
		return
	}
	schedules, total, err := h.schedulerService.ListSchedulesFiltered(orgID, filter, perPage, offset)
	if err != nil {
		apierror.Internal(c, "Failed to list schedules", err)
		return
	}

	formatted, err := h.scheduleResources(c.Request.Context(), user.ID, schedules)
	if err != nil {
		apierror.Internal(c, "Failed to read the schedules' recent runs", err)
		return
	}
	// The JSON:API envelope with meta.pagination: fetchAllPages reads
	// meta.pagination.total-pages and falls back to "one page" when it is absent, which would
	// cap the Schedules screen at 20 rows.
	jsonapi.WriteDocumentMeta(c, http.StatusOK, formatted, scheduleListMeta{
		PaginationMeta: jsonapi.NewPaginationMeta(page, perPage, total), ScheduleTypes: scheduleTypes,
		PatchAttributes:          schedulePatchAttributes,
		ScheduleCreateAttributes: scheduleCreateAttributes,
	})
}

// RunNow triggers immediate execution of a schedule
func (h *ScheduleHandler) RunNow(c *gin.Context) {
	id, err := uuid.Parse(c.Param("schedule_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid schedule ID")
		return
	}

	// RBAC: fetch schedule and check org-level write permission
	schedule, err := h.schedulerService.GetSchedule(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, schedule.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, schedule.OrganizationID, "You do not have permission to run this schedule", "Schedule not found")
		return
	}

	// A disabled job template, or one whose playbook belongs to another project, is a launch failure
	// the caller can act on, and the sibling launch handlers answer it with 409 (jobs.go). Every
	// other failure is logged and answered with an operator-authored message. An inventory source
	// schedule answers once its sync work item is requested, with the run recorded pending; a
	// launcher runs the sync.
	ran, err := h.schedulerService.RunScheduleNowContext(c.Request.Context(), id, &user.ID)
	if h.afterRunNow != nil {
		h.afterRunNow()
	}
	if errors.Is(err, ansible.ErrTemplateDisabled) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Job template is disabled")
		return
	}
	if errors.Is(err, ansible.ErrTemplatePlaybookProject) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", templatePlaybookProjectDetail)
		return
	}
	if errors.Is(err, ansible.ErrTemplateChanged) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", templateChangedDetail)
		return
	}
	if errors.Is(err, ansible.ErrScheduleDeleted) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Schedule not found")
		return
	}
	// The template stopped prompting for a value the schedule stores (#1118). The caller sent nothing,
	// so it is the state of the schedule and its template that refuses the run.
	if errors.Is(err, ansible.ErrNotPrompted) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", notPromptedDetail(err))
		return
	}
	// A disabled inventory source is the same kind of failure for a sync schedule (#885).
	if errors.Is(err, ansible.ErrInventorySourceDisabled) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Inventory source is disabled")
		return
	}
	if errors.Is(err, ansible.ErrPlaybookNoVCSSource) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", ansible.ErrPlaybookNoVCSSource.Error())
		return
	}
	if errors.Is(err, ansible.ErrWorkflowQueueFull) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", ansible.ErrWorkflowQueueFull.Error())
		return
	}
	// A workflow that cannot be launched as it is answers as its own launch route does.
	var refused *ansible.WorkflowLaunchRefusedError
	if errors.As(err, &refused) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", refused.Reason.Error())
		return
	}
	if answeredDeletedParent(c, err) {
		return
	}
	if err != nil {
		apierror.Internal(c, "Failed to run schedule now", err)
		return
	}

	// The schedule as the run left it: for an inventory_sync or a workflow schedule the row its own
	// transaction wrote, which a later run cannot change (#1112); for the other types the row read
	// after the run.
	h.writeScheduleDocument(c, user.ID, http.StatusOK, ran)
}

// recentRunsWindow is how far back a schedule's recent runs reach.
const recentRunsWindow = 24 * time.Hour

// recentRunsLimit is the most recent runs a schedule resource lists.
const recentRunsLimit = 100

// scheduleResources formats schedules for the caller, with their recent runs, read in one pass for
// all of them. A workflow schedule's runs are left out for a caller who may not read them.
func (h *ScheduleHandler) scheduleResources(ctx context.Context, userID uuid.UUID, schedules []models.AnsibleSchedule) ([]jsonapi.Resource[ScheduleAttributes], error) {
	readable, err := h.workflowRunsReadable(ctx, userID, schedules)
	if err != nil {
		return nil, err
	}
	withheld := func(s *models.AnsibleSchedule) bool {
		return s.Type == models.ScheduleTypeWorkflow && !readable[s.ID]
	}
	ids := make([]uuid.UUID, 0, len(schedules))
	for i := range schedules {
		if !withheld(&schedules[i]) {
			ids = append(ids, schedules[i].ID)
		}
	}
	recent, err := h.schedulerService.RecentRuns(ids, time.Now().Add(-recentRunsWindow), recentRunsLimit)
	if err != nil {
		return nil, err
	}
	followed, err := h.schedulerService.LastRunsFollowed(schedules)
	if err != nil {
		return nil, err
	}
	out := make([]jsonapi.Resource[ScheduleAttributes], 0, len(schedules))
	for i := range schedules {
		schedule := &schedules[i]
		resource := formatScheduleResponse(schedule, readable[schedule.ID])
		resource.Attributes.LastRunFollowed = followed[schedule.ID]
		if withheld(schedule) {
			resource.Attributes.RunCount = 0 // left out, as a schedule that has not run leaves it out
		} else {
			applyRecentRuns(&resource.Attributes, recent[schedule.ID])
		}
		out = append(out, resource)
	}
	return out, nil
}

// workflowRunsReadable reports, for each workflow schedule, whether the caller may read its
// workflow's runs, which GetWorkflowJob decides by the same check. Nobody may when the workflow was
// deleted, which deletes its runs, or is another organization's.
func (h *ScheduleHandler) workflowRunsReadable(ctx context.Context, userID uuid.UUID, schedules []models.AnsibleSchedule) (map[uuid.UUID]bool, error) {
	workflows, err := h.schedulerService.ScheduledWorkflows(schedules)
	if err != nil {
		return nil, fmt.Errorf("reading the schedules' workflows: %w", err)
	}
	type scope struct{ organization, project uuid.UUID }
	checked := map[scope]bool{}
	out := make(map[uuid.UUID]bool, len(schedules))
	for i := range schedules {
		if schedules[i].Type != models.ScheduleTypeWorkflow {
			continue
		}
		if schedules[i].WorkflowID == nil {
			continue
		}
		workflow, ok := workflows[*schedules[i].WorkflowID]
		if !ok || workflow.OrganizationID != schedules[i].OrganizationID {
			continue
		}
		key := scope{workflow.OrganizationID, workflow.ProjectID}
		allowed, seen := checked[key]
		if !seen {
			if allowed, err = checkWorkflowPermission(ctx, h.rbacService, userID, &workflow, rbac.PermissionAnsibleJobTemplateRead); err != nil {
				return nil, fmt.Errorf("checking read on the schedules' workflows: %w", err)
			}
			checked[key] = allowed
		}
		out[schedules[i].ID] = allowed
	}
	return out, nil
}

// writeScheduleDocument answers the caller with one schedule resource, its recent runs included.
func (h *ScheduleHandler) writeScheduleDocument(c *gin.Context, userID uuid.UUID, code int, schedule *models.AnsibleSchedule) {
	resources, err := h.scheduleResources(c.Request.Context(), userID, []models.AnsibleSchedule{*schedule})
	if err != nil {
		apierror.Internal(c, "Failed to read the schedule's recent runs", err)
		return
	}
	jsonapi.WriteDocument(c, code, resources[0])
}

// applyRecentRuns fills a schedule's run attributes; nil leaves an empty list, zero counts and no
// failure.
func applyRecentRuns(attrs *ScheduleAttributes, recent *repository.ScheduleRecentRuns) {
	if recent == nil {
		recent = &repository.ScheduleRecentRuns{}
	}
	attrs.RecentRuns = make([]ScheduleRunJSON, 0, len(recent.Runs))
	for _, run := range recent.Runs {
		attrs.RecentRuns = append(attrs.RecentRuns, ScheduleRunJSON{
			Kind: run.Kind, ID: run.ID, Status: run.Status, CreatedAt: jsonapi.FormatTime(run.CreatedAt),
			ScheduledFor: jsonapi.FormatTimePtr(run.ScheduledFor), StartedAt: jsonapi.FormatTimePtr(run.StartedAt), FinishedAt: jsonapi.FormatTimePtr(run.FinishedAt),
			Reason: run.Reason,
		})
	}
	attrs.RecentRunsTruncated = &recent.Truncated
	attrs.RecentRunCounts = &ScheduleRunCountsJSON{
		Pending: recent.Counts.Pending, Running: recent.Counts.Running, Successful: recent.Counts.Successful,
		Failed: recent.Counts.Failed, Canceled: recent.Counts.Canceled,
		Skipped: recent.Counts.Skipped,
	}
	attrs.LatestFailure = &LatestFailureJSON{}
	if f := recent.LatestFailure; f != nil {
		attrs.LatestFailure.Failure = &ScheduleFailureJSON{Kind: f.Kind, ID: f.ID, CreatedAt: jsonapi.FormatTime(f.CreatedAt)}
	}
}
