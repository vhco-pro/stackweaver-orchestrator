// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The verify routes' 503 details (D4 Verify routes).
const (
	verificationTimedOut = "the verification did not finish within its time budget"
	verificationsBusy    = "too many verifications are running"
)

// AuditVerificationAttributes is an audit-verifications resource: the chain, its verdict, the first
// affected sequence (0 when intact) and the head's sequence (0 when there is no head).
type AuditVerificationAttributes struct {
	Chain          string `json:"chain"`
	Verdict        string `json:"verdict"`
	Seq            int64  `json:"seq"`
	CheckedThrough int64  `json:"checked-through"`
}

// AuditVerifyHandler serves the two verify routes.
type AuditVerifyHandler struct {
	db      *gorm.DB
	orgRepo *repository.OrganizationRepository
	rbac    *rbac.Service
	admins  *platformadmin.Service
	slots   chan struct{}
	budget  time.Duration
	mode    AuditProtectionMode
}

// NewAuditVerifyHandler returns the handler. A replica runs at most two verifications at once and
// never more than maxOpenConns minus one when that is positive, so one connection stays for other
// traffic; a request runs under half writeTimeout, or 20 seconds when the write timeout is disabled.
func NewAuditVerifyHandler(db *gorm.DB, orgRepo *repository.OrganizationRepository, rbacService *rbac.Service, admins *platformadmin.Service, maxOpenConns int, writeTimeout time.Duration, mode AuditProtectionMode) *AuditVerifyHandler {
	slots := 2
	if maxOpenConns > 0 && maxOpenConns-1 < slots {
		slots = maxOpenConns - 1
	}
	budget := 20 * time.Second
	if writeTimeout > 0 {
		budget = writeTimeout / 2
	}
	h := &AuditVerifyHandler{db: db, orgRepo: orgRepo, rbac: rbacService, admins: admins, budget: budget, mode: mode}
	if slots > 0 {
		h.slots = make(chan struct{}, slots)
	}
	return h
}

// VerifyOrganization verifies an organization's chain for one of its owners in a browser session.
//
// POST /api/v2/organizations/:name/audit-events/actions/verify
func (h *AuditVerifyHandler) VerifyOrganization(c *gin.Context) {
	start := time.Now()
	if method, _ := c.Get("auth_method"); method != "session" {
		// Every token kind is refused at the organization route; the org wall answered an unknown
		// organization with 404 before this handler ran.
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden, "an organization's audit chain is verified by its owners in a browser session")
		return
	}
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Organization not found")
		return
	}
	userID, ok := c.Get("user_id")
	uid, isUUID := userID.(uuid.UUID)
	if !ok || !isUUID {
		jsonapi.WriteError(c, http.StatusUnauthorized, jsonapi.TitleUnauthorized, "Authentication required")
		return
	}
	owner, err := h.rbac.IsOrgOwner(c.Request.Context(), uid, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "failed to check permissions")
		return
	}
	if !owner {
		jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden, "only the organization's owners verify its audit chain")
		return
	}
	h.verify(c, start, "org:"+org.ID.String())
}

// VerifyPlatform verifies the platform chain, or with ?chain=org:<uuid> any organization's chain, a
// deleted organization's included, for a platform administrator.
//
// POST /api/v2/admin/audit-events/actions/verify
func (h *AuditVerifyHandler) VerifyPlatform(c *gin.Context) {
	start := time.Now()
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	chain := "platform"
	if raw, sent := c.GetQuery("chain"); sent {
		switch {
		case raw == "platform":
		case strings.HasPrefix(raw, "org:"):
			id, err := uuid.Parse(strings.TrimPrefix(raw, "org:"))
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "chain must be platform or org:<uuid>")
				return
			}
			chain = "org:" + id.String()
		default:
			jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "chain must be platform or org:<uuid>")
			return
		}
	}
	h.verify(c, start, chain)
}

func (h *AuditVerifyHandler) verify(c *gin.Context, start time.Time, chain string) {
	if h.slots == nil {
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", verificationsBusy)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", verificationsBusy)
		return
	}
	ctx, cancel := context.WithDeadline(c.Request.Context(), start.Add(h.budget))
	defer cancel()
	v, err := models.VerifyAuditChainWithCatalogue(ctx, h.db, chain, h.mode == AuditProtectionTwoRole)
	if err != nil {
		var pgErr *pgconn.PgError
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &pgErr) && pgErr.Code == "57014") {
			jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", verificationTimedOut)
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, jsonapi.TitleInternal, "the verification failed")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[AuditVerificationAttributes]{
		ID: chain, Type: "audit-verifications",
		Attributes: AuditVerificationAttributes{Chain: chain, Verdict: v.Verdict, Seq: v.Seq, CheckedThrough: v.CheckedThrough},
	})
}
