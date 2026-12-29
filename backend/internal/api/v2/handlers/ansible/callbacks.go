// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

const (
	callbackRefusedDetail       = "Provisioning callbacks are not enabled for this template or the key is wrong"
	callbackNoSingleMatchDetail = "The calling address does not match exactly one host of the template's inventory"
	callbackFailedDetail        = "Failed to launch job"
	callbackConnectionDetail    = "The job template's variables set how its jobs connect, so it takes no provisioning callbacks"
)

// ProvisioningCallbackHandler serves AWX-style provisioning callbacks: a freshly provisioned host
// POSTs the template's host config key to request its own configuration, and the job is bound to that
// host. The endpoint is public (key-authenticated) and must be registered outside the auth
// middleware, mirroring the VCS webhook endpoints.
type ProvisioningCallbackHandler struct {
	templateRepo *repository.AnsibleJobTemplateRepository
	jobService   *ansible.JobService
	names        *callerNames
}

// NewProvisioningCallbackHandler creates a provisioning callback handler.
func NewProvisioningCallbackHandler(templateRepo *repository.AnsibleJobTemplateRepository, jobService *ansible.JobService) *ProvisioningCallbackHandler {
	return &ProvisioningCallbackHandler{templateRepo: templateRepo, jobService: jobService, names: newCallerNames(net.DefaultResolver)}
}

// Handle processes a provisioning callback. A new job answers 201 and the caller's unfinished one 200.
// POST /api/v2/ansible/job-templates/:id/callback  {"host_config_key": "..."} or host_config_key=...
func (h *ProvisioningCallbackHandler) Handle(c *gin.Context) {
	address, addressErr := netip.ParseAddr(c.ClientIP())
	address = address.Unmap()
	// A call that cannot be read is refused with a reason of our own: what it sent stays out of the log.
	refuse := func(reason, detail string, parsed ...any) {
		if addressErr == nil {
			parsed = append(parsed, "address", address)
		}
		logger.Info("Provisioning callback", append(parsed, "outcome", ansible.CallbackRefused, "reason", reason)...)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", detail)
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		refuse("the template ID is not valid", "Invalid job template ID")
		return
	}
	key, err := hostConfigKey(c)
	if err != nil || key == "" {
		refuse("the call holds no readable host_config_key", "host_config_key is required", "template", id)
		return
	}
	if addressErr != nil {
		refuse("the caller's address is not readable", callbackNoSingleMatchDetail, "template", id)
		return
	}

	job, outcome, err := h.admit(c.Request.Context(), id, key, address)
	if err != nil {
		logger.Info("Provisioning callback", "template", id, "address", address, "outcome", outcome, "reason", err.Error())
		answerRefusedCallback(c, err)
		return
	}
	logger.Info("Provisioning callback", "template", id, "job", job.ID, "address", address, "outcome", outcome)
	status := http.StatusCreated
	if outcome == ansible.CallbackExisting {
		status = http.StatusOK
	}
	jsonapi.WriteDocument(c, status, jsonapi.Resource[CallbackJobAttributes]{
		ID:         job.ID.String(),
		Type:       "ansible-jobs",
		Attributes: CallbackJobAttributes{Status: job.Status, Limit: job.Limit},
	})
}

// admit decides a callback. The key comes before any other work, the lookup of the caller's names
// included; LaunchCallback checks it again, on the row it locks.
func (h *ProvisioningCallbackHandler) admit(ctx context.Context, id uuid.UUID, key string, address netip.Addr) (*models.AnsibleJob, ansible.CallbackOutcome, error) {
	template, err := h.templateRepo.GetByID(id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ansible.CallbackRefused, ansible.ErrCallbackTemplateNotFound
	}
	if err != nil {
		return nil, ansible.CallbackRefused, fmt.Errorf("reading the job template: %w", err)
	}
	if !ansible.AcceptsCallback(template, key) {
		return nil, ansible.CallbackRefused, ansible.ErrCallbackRefused
	}
	return h.jobService.LaunchCallback(ctx, id, key, ansible.CallbackCaller{Address: address, Names: h.names.confirmed(ctx, address)})
}

// hostConfigKey reads host_config_key from a form body or a JSON body. A body sent as a form that is
// none is read as JSON: curl sends every body as a form unless it is told otherwise.
func hostConfigKey(c *gin.Context) (string, error) {
	body, err := c.GetRawData()
	if err != nil {
		return "", fmt.Errorf("reading the body: %w", err)
	}
	if strings.EqualFold(c.ContentType(), "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(body)); err == nil && form.Has("host_config_key") {
			return form.Get("host_config_key"), nil
		}
	}
	var req struct {
		HostConfigKey string `json:"host_config_key" binding:"required"`
	}
	if err := binding.JSON.BindBody(body, &req); err != nil {
		return "", fmt.Errorf("decoding the body: %w", err)
	}
	return req.HostConfigKey, nil
}

// answerRefusedCallback answers a callback that made no job. The caller holds only the template's key,
// so a sentence of the service that can name a variable stays in the log.
func answerRefusedCallback(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ansible.ErrCallbackTemplateNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
	case errors.Is(err, ansible.ErrCallbackRefused):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", callbackRefusedDetail)
	case errors.Is(err, ansible.ErrCallbackNoSingleMatch):
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", callbackNoSingleMatchDetail)
	case errors.Is(err, ansible.ErrCallbackConnectionVariables):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", callbackConnectionDetail)
	case writeExtraVarsNotStorable(c, err):
	case launchRefusalIsSafeToEcho(err):
		// The pool and identity refusals name only the pool, the project and the binding (#1376).
		launchAccepted(c, err, callbackFailedDetail)
	default:
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", callbackFailedDetail)
	}
}
