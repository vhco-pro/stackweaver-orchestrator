// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
)

// AuditProtectionMode is what keeps the audit trail append-only in this deployment.
type AuditProtectionMode string

const (
	// AuditProtectionTriggerOnly is one database login: triggers refuse a change to the trail, and the
	// login that owns the tables could remove them.
	AuditProtectionTriggerOnly AuditProtectionMode = "trigger-only"
	// AuditProtectionTwoRole is a login of its own for migrations, so the login the API serves with holds
	// no privilege to change the trail or its triggers.
	AuditProtectionTwoRole AuditProtectionMode = "two-role"
)

// AuditProtectionAttributes is the audit-protections resource.
type AuditProtectionAttributes struct {
	Mode AuditProtectionMode `json:"mode"`
}

// AuditProtectionHandler serves the mode this process verified when it started. A grant changed since
// then shows at the next start, which refuses it.
type AuditProtectionHandler struct {
	admins *platformadmin.Service
	mode   AuditProtectionMode
}

// NewAuditProtectionHandler returns the handler for a process that started in mode.
func NewAuditProtectionHandler(admins *platformadmin.Service, mode AuditProtectionMode) *AuditProtectionHandler {
	return &AuditProtectionHandler{admins: admins, mode: mode}
}

// Show answers the protection mode to a platform administrator.
//
// GET /api/v2/admin/audit-protection
func (h *AuditProtectionHandler) Show(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[AuditProtectionAttributes]{
		ID: "current", Type: "audit-protections", Attributes: AuditProtectionAttributes{Mode: h.mode},
	})
}
