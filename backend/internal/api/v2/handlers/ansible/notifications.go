// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// NotificationHandler manages org-scoped notification templates and their
// attachments to job templates / workflows.
type NotificationHandler struct {
	repo            *repository.AnsibleNotificationRepository
	templateRepo    *repository.AnsibleJobTemplateRepository
	workflowRepo    *repository.AnsibleWorkflowRepository
	orgRepo         *repository.OrganizationRepository
	authService     *auth.Service
	rbacService     *rbac.Service
	cryptoService   *crypto.CryptoService
	notificationSvc *ansible.NotificationService
}

// NewNotificationHandler creates a notification handler.
func NewNotificationHandler(
	repo *repository.AnsibleNotificationRepository,
	templateRepo *repository.AnsibleJobTemplateRepository,
	workflowRepo *repository.AnsibleWorkflowRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	cryptoService *crypto.CryptoService,
	notificationSvc *ansible.NotificationService,
) *NotificationHandler {
	return &NotificationHandler{
		repo:            repo,
		templateRepo:    templateRepo,
		workflowRepo:    workflowRepo,
		orgRepo:         orgRepo,
		authService:     authService,
		rbacService:     rbacService,
		cryptoService:   cryptoService,
		notificationSvc: notificationSvc,
	}
}

// resolveOrg checks the caller's org-level ansible permission. Writes the error
// response and returns nil on failure.
func (h *NotificationHandler) resolveOrg(c *gin.Context, write bool) *models.Organization {
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil
	}
	var hasPermission bool
	if write {
		hasPermission, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, org.ID)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil
	}
	if !hasPermission {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to manage notifications in this organization")
		return nil
	}
	return org
}

// formatNotificationTemplate is a channel as the API returns it. A stored configuration that cannot
// be opened is returned as null, never as empty settings, and the API log says why: a caller must
// not take it for a channel without settings and save that.
func (h *NotificationHandler) formatNotificationTemplate(t *models.AnsibleNotificationTemplate) jsonapi.Resource[NotificationTemplateAttributes] {
	var config map[string]interface{}
	opened, err := ansible.OpenNotificationConfig(h.cryptoService, t)
	if err != nil {
		logger.Errorf("Notification template %s: %v", t.ID, err)
	} else {
		_ = json.Unmarshal(opened, &config)
		if config == nil {
			config = map[string]interface{}{}
		}
	}
	return jsonapi.Resource[NotificationTemplateAttributes]{
		ID:   t.ID.String(),
		Type: "ansible-notification-templates",
		Attributes: NotificationTemplateAttributes{
			Name:             t.Name,
			Description:      t.Description,
			NotificationType: t.Type,
			Config:           config,
			HasSecret:        t.Secret != "",
			CreatedAt:        jsonapi.FormatTime(t.CreatedAt),
		},
	}
}

// readerConfigKeys are the configuration values of each channel type that a caller who may not change
// the channel sees. The rest is left out: an email channel's account, sender and recipients, and
// anything the type does not define.
var readerConfigKeys = map[models.NotificationType][]string{
	models.NotificationTypeWebhook: {"url", "method", "headers", "username", "skip_tls_verify"},
	models.NotificationTypeEmail:   {"host", "port", "use_tls"},
	models.NotificationTypeTeams:   {"url"},
}

// readerConfig is a channel's configuration as a caller who may not change the channel sees it.
// Header values and the path and query of an address commonly carry the credential of the service
// they reach, so headers keep their names only and an address its scheme and host.
func readerConfig(kind models.NotificationType, config map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(config))
	for _, key := range readerConfigKeys[kind] {
		value, ok := config[key]
		if !ok {
			continue
		}
		switch key {
		case "headers":
			names := map[string]interface{}{}
			if headers, ok := value.(map[string]interface{}); ok {
				for name := range headers {
					names[name] = ""
				}
			}
			out[key] = names
		case "url":
			out[key] = ""
			if raw, ok := value.(string); ok {
				if u, err := url.Parse(raw); err == nil && u.Host != "" {
					out[key] = u.Scheme + "://" + u.Host
				}
			}
		default:
			out[key] = value
		}
	}
	return out
}

// The JSON:API resource types of the notification request documents.
const (
	notificationTemplatesType   = "ansible-notification-templates"
	notificationAttachmentsType = "ansible-notification-attachments"
)

// NotificationTemplateRequest is the create and update document of a notification template
// (#858, D5), its attributes spelled as the resource spells them.
type NotificationTemplateRequest struct {
	Data *notificationTemplateData `json:"data" binding:"required"`
}

type notificationTemplateData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name string `json:"name"`
		// Description is a pointer so an update that omits it leaves it as it is.
		Description      *string                `json:"description"`
		NotificationType string                 `json:"notification-type"`
		Config           map[string]interface{} `json:"config"`
		// Secret is the channel's sensitive value (webhook basic-auth password /
		// SMTP password); stored encrypted, never returned.
		Secret *string `json:"secret"`
	} `json:"attributes"`
}

type updateNotificationTemplateRequest struct {
	Data *struct {
		notificationTemplateData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *NotificationTemplateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

func (r *updateNotificationTemplateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// List notification templates.
// GET /api/v2/organizations/:name/ansible/notification-templates
func (h *NotificationHandler) List(c *gin.Context) {
	org := h.resolveOrg(c, false)
	if org == nil {
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	manages, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	manages = manages && middleware.TokenMayWriteOrg(c, org.ID)
	templates, err := h.repo.ListByOrganization(org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list notification templates")
		return
	}
	data := make([]jsonapi.Resource[NotificationTemplateAttributes], 0, len(templates))
	for i := range templates {
		resource := h.formatNotificationTemplate(&templates[i])
		if !manages && resource.Attributes.Config != nil {
			full := resource.Attributes.Config
			reduced := readerConfig(templates[i].Type, full)
			resource.Attributes.ConfigWithheld = !reflect.DeepEqual(full, reduced)
			resource.Attributes.Config = reduced
		}
		data = append(data, resource)
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Create a notification template.
// POST /api/v2/organizations/:name/ansible/notification-templates
func (h *NotificationHandler) Create(c *gin.Context) {
	org := h.resolveOrg(c, true)
	if org == nil {
		return
	}
	var body NotificationTemplateRequest
	if !jsonapi.BindDocument(c, &body, notificationTemplatesType) {
		return
	}
	req := body.Data.Attributes
	if req.Name == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "name is required")
		return
	}
	if utf8.RuneCountInString(req.Name) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}
	nType := models.NotificationType(req.NotificationType)
	if nType != models.NotificationTypeWebhook && nType != models.NotificationTypeEmail && nType != models.NotificationTypeTeams {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "notification-type must be webhook, email, or teams")
		return
	}
	configJSON, err := json.Marshal(req.Config)
	if err != nil {
		configJSON = []byte("{}")
	}
	if err := ansible.CheckNotificationConfig(nType, configJSON); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	// The configuration is stored sealed for this channel, so the channel's id is chosen first.
	id := uuid.New()
	storedConfig, err := ansible.SealNotificationConfig(h.cryptoService, org.ID, id, configJSON)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt the configuration")
		return
	}
	template := &models.AnsibleNotificationTemplate{
		ID:             id,
		OrganizationID: org.ID,
		Name:           req.Name,
		Description:    derefString(req.Description),
		Type:           nType,
		Config:         datatypes.JSON(storedConfig),
	}
	if req.Secret != nil && *req.Secret != "" && h.cryptoService != nil {
		encrypted, err := h.cryptoService.Encrypt(*req.Secret)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt secret")
			return
		}
		template.Secret = encrypted
	}
	if err := h.repo.Create(template); err != nil {
		if repository.IsUniqueViolationOn(err, "idx_org_notification") {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A notification template with this name already exists in this organization")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "Could not create the notification template")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, h.formatNotificationTemplate(template))
}

// Update a notification template.
// PATCH /api/v2/ansible/notification-templates/:id
func (h *NotificationHandler) Update(c *gin.Context) {
	template := h.resolveTemplate(c, true)
	if template == nil {
		return
	}
	var body updateNotificationTemplateRequest
	if !jsonapi.BindDocument(c, &body, notificationTemplatesType) {
		return
	}
	if !jsonapi.ValidatePatchUUID(c, body.Data.ID, template.ID) {
		return
	}
	req := body.Data.Attributes
	if utf8.RuneCountInString(req.Name) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}
	// Only what the request names is written, under the template's lock (#1330).
	columns := map[string]any{}
	if req.Name != "" {
		columns["name"] = req.Name
	}
	if req.Description != nil {
		columns["description"] = *req.Description
	}
	// newConfig is the configuration document the request sets; the column takes it sealed.
	var newConfig []byte
	if req.Config != nil {
		if configJSON, err := json.Marshal(req.Config); err == nil {
			if err := ansible.CheckNotificationConfig(template.Type, configJSON); err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
				return
			}
			stored, err := ansible.SealNotificationConfig(h.cryptoService, template.OrganizationID, template.ID, configJSON)
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt the configuration")
				return
			}
			newConfig = configJSON
			columns["config"] = datatypes.JSON(stored)
		}
	}
	if req.Secret != nil && h.cryptoService != nil {
		if *req.Secret == "" {
			columns["secret"] = ""
		} else {
			encrypted, err := h.cryptoService.Encrypt(*req.Secret)
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to encrypt secret")
				return
			}
			columns["secret"] = encrypted
		}
	}
	updated, err := h.repo.UpdateLocked(c.Request.Context(), template.ID, func(_ *gorm.DB, current *models.AnsibleNotificationTemplate) (map[string]any, error) {
		_, changesConfig := columns["config"]
		_, changesSecret := columns["secret"]
		// The stored configuration may be sealed. One that cannot be opened is never replaced by an
		// ordinary save: the caller was shown no settings, and what is stored may be recoverable.
		before, err := ansible.OpenNotificationConfig(h.cryptoService, current)
		if err != nil && changesConfig {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict",
				"The channel's stored settings cannot be read with the installation's encryption key, so they are not replaced. Restore the key they were stored with, or delete the channel and create it again.")
			return nil, errUpdateAnswered
		}
		if current.Secret != "" && changesConfig && !changesSecret &&
			!ansible.NotificationSecretMayStay(current.Type, before, newConfig) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
				"The channel's stored secret belongs to its current address, username and TLS settings. Send the secret again with the new ones, or an empty secret to remove it.")
			return nil, errUpdateAnswered
		}
		return columns, nil
	})
	switch {
	case errors.Is(err, errUpdateAnswered):
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Notification template not found")
		return
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A notification template with this name already exists in this organization")
		return
	case err != nil:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update notification template")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, h.formatNotificationTemplate(updated))
}

// Delete a notification template (and its attachments).
// DELETE /api/v2/ansible/notification-templates/:id
func (h *NotificationHandler) Delete(c *gin.Context) {
	template := h.resolveTemplate(c, true)
	if template == nil {
		return
	}
	if err := h.repo.Delete(template.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete notification template")
		return
	}
	c.Status(http.StatusNoContent)
}

// TestSend delivers a synthetic payload over the template's channel.
// POST /api/v2/ansible/notification-templates/:id/test
func (h *NotificationHandler) TestSend(c *gin.Context) {
	template := h.resolveTemplate(c, true)
	if template == nil {
		return
	}
	if h.notificationSvc == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Notification service not configured")
		return
	}
	if err := h.notificationSvc.TestSend(c.Request.Context(), template.ID); err != nil {
		jsonapi.WriteError(c, http.StatusBadGateway, "Bad Gateway", err.Error())
		return
	}
	c.Status(http.StatusNoContent)
}

// resolveTemplate loads a template by :id and checks org permission on its org.
func (h *NotificationHandler) resolveTemplate(c *gin.Context, write bool) *models.AnsibleNotificationTemplate {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid notification template ID")
		return nil
	}
	template, err := h.repo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Notification template not found")
		return nil
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil
	}
	var hasPermission bool
	if write {
		hasPermission, err = h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, template.OrganizationID)
	} else {
		hasPermission, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, template.OrganizationID)
	}
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, template.OrganizationID, "You do not have permission to manage this notification template", "Notification template not found")
		return nil
	}
	return template
}

// attachRequest is the flat JSON body of an attach. OnSuccess and OnFailure are pointers so an
// absent key can default to on while a sent false is stored as false; OnStarted defaults to off,
// which a plain bool already gives.
// NotificationAttachmentRequest is the attach document (#858, D5). The three flags keep the
// Go types the flat body had, which is what their defaults rest on: on-started is off when
// omitted, on-success and on-failure are on when omitted. What is attached to what travels as
// the relationships the attachment resource already answers with.
type NotificationAttachmentRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			OnStarted bool  `json:"on-started"`
			OnSuccess *bool `json:"on-success"`
			OnFailure *bool `json:"on-failure"`
		} `json:"attributes"`
		Relationships struct {
			NotificationTemplate *jsonapi.Relationship `json:"notification-template"`
			JobTemplate          *jsonapi.Relationship `json:"job-template"`
			Workflow             *jsonapi.Relationship `json:"workflow"`
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *NotificationAttachmentRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// Attach binds a notification template to a job template or workflow.
// POST /api/v2/organizations/:name/ansible/notification-attachments
func (h *NotificationHandler) Attach(c *gin.Context) {
	org := h.resolveOrg(c, true)
	if org == nil {
		return
	}
	var body NotificationAttachmentRequest
	if !jsonapi.BindDocument(c, &body, notificationAttachmentsType) {
		return
	}
	attrs, rels := body.Data.Attributes, body.Data.Relationships
	notificationTemplateID, ok := jsonapi.RelationshipID(c, rels.NotificationTemplate, "notification-template", notificationTemplatesType)
	if !ok {
		return
	}
	jobTemplateID, ok := jsonapi.RelationshipID(c, rels.JobTemplate, "job-template", "ansible-job-templates")
	if !ok {
		return
	}
	workflowID, ok := jsonapi.RelationshipID(c, rels.Workflow, "workflow", "ansible-workflows")
	if !ok {
		return
	}
	if notificationTemplateID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "the notification-template relationship is required")
		return
	}
	if (jobTemplateID == "") == (workflowID == "") {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "exactly one of the job-template or workflow relationships is required")
		return
	}
	ntID, err := uuid.Parse(notificationTemplateID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid notification template ID")
		return
	}
	notification, err := h.repo.GetByID(ntID)
	if err != nil || notification.OrganizationID != org.ID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Notification template not found in this organization")
		return
	}

	attachment := &models.AnsibleNotificationAttachment{
		NotificationTemplateID: ntID,
		OnStarted:              attrs.OnStarted,
		OnSuccess:              true,
		OnFailure:              true,
	}
	if attrs.OnSuccess != nil {
		attachment.OnSuccess = *attrs.OnSuccess
	}
	if attrs.OnFailure != nil {
		attachment.OnFailure = *attrs.OnFailure
	}
	if jobTemplateID != "" {
		jtID, err := uuid.Parse(jobTemplateID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
			return
		}
		jobTemplate, err := h.templateRepo.GetByID(jtID)
		if err != nil || jobTemplate.Project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found in this organization")
			return
		}
		attachment.JobTemplateID = &jtID
	} else {
		wfID, err := uuid.Parse(workflowID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workflow ID")
			return
		}
		workflow, err := h.workflowRepo.GetByID(wfID)
		if err != nil || workflow.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workflow not found in this organization")
			return
		}
		attachment.WorkflowID = &wfID
	}

	if err := h.repo.CreateAttachment(attachment); err != nil {
		if errors.Is(err, repository.ErrTooManyAttachments) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
				fmt.Sprintf("a job template or workflow can have at most %d notifications attached", repository.MaxNotificationAttachments))
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to attach notification")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, formatAttachment(attachment, &notification.Name))
}

// Detach removes a notification attachment.
// DELETE /api/v2/organizations/:name/ansible/notification-attachments/:attachment_id
func (h *NotificationHandler) Detach(c *gin.Context) {
	org := h.resolveOrg(c, true)
	if org == nil {
		return
	}
	id, err := uuid.Parse(c.Param("attachment_id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid attachment ID")
		return
	}
	// Org boundary: the attachment's channel must belong to the URL org, or a
	// caller could delete another org's attachment by ID.
	attachment, err := h.repo.GetAttachmentByID(id)
	if err != nil || attachment.NotificationTemplate.OrganizationID != org.ID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Notification attachment not found in this organization")
		return
	}
	if err := h.repo.DeleteAttachment(id); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to detach notification")
		return
	}
	c.Status(http.StatusNoContent)
}

// ListForJobTemplate lists a job template's notification attachments.
// GET /api/v2/ansible/job-templates/:id/notifications
func (h *NotificationHandler) ListForJobTemplate(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}
	// Authorize: the caller must be able to read Ansible in the template's
	// organization (attachments expose channel names + trigger config).
	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, template.Project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, template.Project.OrganizationID, "You don't have permission to view this template's notifications", "Job template not found")
		return
	}
	attachments, err := h.repo.ListAttachmentsByJobTemplate(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list notifications")
		return
	}
	data := make([]jsonapi.Resource[NotificationAttachmentAttributes], 0, len(attachments))
	for i := range attachments {
		data = append(data, formatAttachment(&attachments[i], &attachments[i].NotificationTemplate.Name))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

func formatAttachment(a *models.AnsibleNotificationAttachment, templateName *string) jsonapi.Resource[NotificationAttachmentAttributes] {
	attrs := NotificationAttachmentAttributes{
		OnStarted: a.OnStarted,
		OnSuccess: a.OnSuccess,
		OnFailure: a.OnFailure,
	}
	if templateName != nil {
		attrs.NotificationTemplateName = *templateName
	}
	rels := NotificationAttachmentRelationships{
		NotificationTemplate: jsonapi.ToOne(a.NotificationTemplateID.String(), "ansible-notification-templates"),
	}
	if a.JobTemplateID != nil {
		r := jsonapi.ToOne(a.JobTemplateID.String(), "ansible-job-templates")
		rels.JobTemplate = &r
	}
	if a.WorkflowID != nil {
		r := jsonapi.ToOne(a.WorkflowID.String(), "ansible-workflows")
		rels.Workflow = &r
	}
	return jsonapi.Resource[NotificationAttachmentAttributes]{
		ID:            a.ID.String(),
		Type:          "ansible-notification-attachments",
		Attributes:    attrs,
		Relationships: rels,
	}
}

// derefString is the value s points to, or "" for nil.
func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
