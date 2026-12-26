// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"crypto/subtle"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// ProvisioningCallbackHandler serves AWX-style provisioning callbacks: a
// freshly provisioned host POSTs the template's host config key to request its
// own configuration; the launched job is limited to that host. The endpoint is
// public (key-authenticated) and must be registered outside the auth
// middleware, mirroring the VCS webhook endpoints.
type ProvisioningCallbackHandler struct {
	templateRepo  *repository.AnsibleJobTemplateRepository
	inventoryRepo *repository.AnsibleInventoryRepository
	jobService    *ansible.JobService
}

// NewProvisioningCallbackHandler creates a provisioning callback handler.
func NewProvisioningCallbackHandler(
	templateRepo *repository.AnsibleJobTemplateRepository,
	inventoryRepo *repository.AnsibleInventoryRepository,
	jobService *ansible.JobService,
) *ProvisioningCallbackHandler {
	return &ProvisioningCallbackHandler{
		templateRepo:  templateRepo,
		inventoryRepo: inventoryRepo,
		jobService:    jobService,
	}
}

// Handle processes a provisioning callback.
// POST /api/v2/ansible/job-templates/:id/callback  {"host_config_key": "..."}
func (h *ProvisioningCallbackHandler) Handle(c *gin.Context) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}
	var req struct {
		HostConfigKey string `json:"host_config_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.HostConfigKey == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "host_config_key is required")
		return
	}
	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}
	if !template.AllowCallbacks || template.HostConfigKey == "" ||
		subtle.ConstantTimeCompare([]byte(template.HostConfigKey), []byte(req.HostConfigKey)) != 1 {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Provisioning callbacks are not enabled for this template or the key is wrong")
		return
	}
	if template.Disabled {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Job template is disabled")
		return
	}

	// The requesting host must exist in the template's inventory: match the
	// caller's IP against host names and connection addresses.
	clientIP := c.ClientIP()
	hostName := h.findRequestingHost(template.InventoryID, clientIP)
	if hostName == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Requesting host "+clientIP+" was not found in the template's inventory")
		return
	}

	// Snapshot the template's credential set onto this launch, as a normal
	// template launch does.
	templateCredentialIDs, err := h.templateRepo.ListCredentialIDs(template.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read template credentials")
		return
	}

	input := ansible.LaunchJobInput{
		ProjectID:   template.ProjectID,
		PlaybookID:  template.PlaybookID,
		InventoryID: template.InventoryID,
		TemplateID:  &template.ID,
		Name:        "Callback: " + template.Name + " (" + hostName + ")",
		JobType:     ansible.TemplateJobType(template),
		ExtraVars:   models.JobExtraVars(template.ExtraVars),
		Limit:       hostName, // callbacks only configure the requesting host
		// The executor keeps the job's ansible.cfg from connecting to another host.
		CallbackAddress: clientIP,
		LaunchType:      models.JobLaunchCallback,
		Tags:            template.Tags,
		SkipTags:        template.SkipTags,
		Verbosity:       template.Verbosity,
		Forks:           template.Forks,
		CredentialIDs:   templateCredentialIDs,
		// The pool resolves as for every template launch: the template's, else the project's or
		// the organization's default, else hosted capacity (#1376).
		BecomeEnabled: template.BecomeEnabled,
		DiffMode:      template.DiffMode,
	}
	job, err := h.jobService.LaunchJob(c.Request.Context(), input)
	if err != nil && !launchRefusalIsSafeToEcho(err) {
		// The caller holds only the template's key: the service's sentence, which can name a
		// variable, is logged and not echoed.
		apierror.Internal(c, "Failed to launch job", err)
		return
	}
	// The pool and identity refusals name only the pool, the project and the binding (#1376).
	if !launchAccepted(c, err, "Failed to launch the provisioning callback's job") {
		return
	}
	logger.Infof("Provisioning callback: launched job %s for host %s (template %s)", job.ID, hostName, template.Name)
	jsonapi.WriteDocument(c, http.StatusCreated, jsonapi.Resource[CallbackJobAttributes]{
		ID:         job.ID.String(),
		Type:       "ansible-jobs",
		Attributes: CallbackJobAttributes{Status: job.Status, Limit: hostName},
	})
}

// findRequestingHost matches a client IP against the inventory's hosts (name,
// connection hostname, or ansible_host variable). Returns the inventory host
// name or "".
func (h *ProvisioningCallbackHandler) findRequestingHost(inventoryID uuid.UUID, clientIP string) string {
	const pageSize = 500
	for offset := 0; ; offset += pageSize {
		hosts, err := h.inventoryRepo.PageHosts(inventoryID, pageSize, offset)
		if err != nil || len(hosts) == 0 {
			return ""
		}
		for i := range hosts {
			host := &hosts[i]
			if host.Name == clientIP || host.Hostname == clientIP {
				return host.Name
			}
			// Read through the engine's tag: for a host a dynamic source discovered, the stored
			// ansible_host is {"__ansible_unsafe": "address"} and not a bare string.
			if ah, ok := ansible.VariableText(host.Variables["ansible_host"]); ok && ah == clientIP {
				return host.Name
			}
		}
		if len(hosts) < pageSize {
			return ""
		}
	}
}
