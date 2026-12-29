// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// accountWelcomesType is the JSON:API type of a person's welcome page.
const accountWelcomesType = "account-welcomes"

// welcomeTools are the tools a person can start with, in the order they are stored.
var welcomeTools = []string{"opentofu", "ansible"}

// AccountWelcomeHandler serves the signed-in person's way to their first organization (#1685): whether
// the welcome page shows, which presentation of it, and how far they are.
type AccountWelcomeHandler struct {
	welcomes *repository.AccountWelcomeRepository
	auth     *auth.Service
	admins   *platformadmin.Service
	// intn draws the presentation; tests replace it.
	intn func(n int) int
}

// NewAccountWelcomeHandler creates the handler.
func NewAccountWelcomeHandler(welcomes *repository.AccountWelcomeRepository, auth *auth.Service, admins *platformadmin.Service) *AccountWelcomeHandler {
	return &AccountWelcomeHandler{welcomes: welcomes, auth: auth, admins: admins, intn: rand.IntN}
}

// AccountWelcomeAttributes is the account-welcomes resource. Variant and Step are null until the page
// was shown.
type AccountWelcomeAttributes struct {
	Active  bool     `json:"active"`
	Variant *string  `json:"variant"`
	Step    *string  `json:"step"`
	Tools   []string `json:"tools"`
}

// AccountWelcomeRelationships names the organization the person created since the page was shown,
// while they own it.
type AccountWelcomeRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
}

// StartAccountWelcomeRequest starts the page. It carries nothing but its type.
type StartAccountWelcomeRequest struct {
	Data *struct {
		Type string `json:"type"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *StartAccountWelcomeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdateAccountWelcomeRequest saves what the person starts with, or the step they reached in the
// organization the document names.
type UpdateAccountWelcomeRequest struct {
	Data *struct {
		Type       string `json:"type"`
		Attributes struct {
			Tools *[]string `json:"tools"`
			Step  *string   `json:"step"`
		} `json:"attributes"`
		Relationships struct {
			Organization struct {
				Data *jsonapi.ResourceID `json:"data"`
			} `json:"organization"`
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

// PrimaryType reports data.type and whether data was sent (jsonapi.TypedDocument).
func (r *UpdateAccountWelcomeRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// Show returns the state and changes nothing.
// GET /api/v2/account/welcome
func (h *AccountWelcomeHandler) Show(c *gin.Context) {
	user, ok := h.caller(c)
	if !ok {
		return
	}
	h.answer(c, http.StatusOK, user)
}

// Start records that the page is shown and picks its presentation. A second start answers the same.
// POST /api/v2/account/welcome
func (h *AccountWelcomeHandler) Start(c *gin.Context) {
	var req StartAccountWelcomeRequest
	if !jsonapi.BindDocument(c, &req, accountWelcomesType) {
		return
	}
	user, ok := h.caller(c)
	if !ok {
		return
	}
	if !h.admins.CanCreateOrganizations(c.Request.Context(), user) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "organization creation is limited to platform administrators on this installation")
		return
	}
	variant, drawn := h.pick()
	state, err := h.welcomes.Start(c.Request.Context(), user.ID, variant, drawn)
	if err != nil {
		writeWelcomeError(c, err)
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, welcomeResource(user, state))
}

// pick returns the operator's presentation, or one drawn with equal chances.
func (h *AccountWelcomeHandler) pick() (variant string, drawn bool) {
	if fixed := h.admins.WelcomeVariant(); fixed != platformadmin.WelcomeVariantRotate {
		return string(fixed), false
	}
	variants := models.WelcomeVariants()
	return variants[h.intn(len(variants))], true
}

// Update saves the tools or the step.
// PATCH /api/v2/account/welcome
func (h *AccountWelcomeHandler) Update(c *gin.Context) {
	var req UpdateAccountWelcomeRequest
	if !jsonapi.BindDocument(c, &req, accountWelcomesType) {
		return
	}
	user, ok := h.caller(c)
	if !ok {
		return
	}
	tools, step := req.Data.Attributes.Tools, req.Data.Attributes.Step
	if (tools == nil) == (step == nil) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "send either tools or step")
		return
	}

	if tools != nil {
		stored, ok := storedWelcomeTools(*tools)
		if !ok {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "tools must be opentofu, ansible or both")
			return
		}
		if err := h.welcomes.SaveTools(c.Request.Context(), user.ID, stored); err != nil {
			writeWelcomeError(c, err)
			return
		}
		h.answer(c, http.StatusOK, user)
		return
	}

	if !slices.Contains([]string{models.WelcomeStepGit, models.WelcomeStepPeople, models.WelcomeStepDone}, *step) {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "step must be git, people or done")
		return
	}
	org := req.Data.Relationships.Organization.Data
	if org == nil || org.ID == "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Relationship", "a step names the organization it is about")
		return
	}
	if err := h.welcomes.SaveStep(c.Request.Context(), user.ID, org.ID, *step); err != nil {
		writeWelcomeError(c, err)
		return
	}
	h.answer(c, http.StatusOK, user)
}

// storedWelcomeTools is the stored form of the tools: each once, in one order. It reports false for an
// empty or unknown choice.
func storedWelcomeTools(tools []string) (string, bool) {
	var stored []string
	for _, tool := range welcomeTools {
		if slices.Contains(tools, tool) {
			stored = append(stored, tool)
		}
	}
	unknown := slices.ContainsFunc(tools, func(tool string) bool { return !slices.Contains(welcomeTools, tool) })
	return strings.Join(stored, ","), len(stored) > 0 && !unknown
}

func (h *AccountWelcomeHandler) caller(c *gin.Context) (*models.User, bool) {
	user, err := h.auth.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	return user, true
}

func (h *AccountWelcomeHandler) answer(c *gin.Context, status int, user *models.User) {
	state, err := h.welcomes.State(c.Request.Context(), user.ID)
	if err != nil {
		writeWelcomeError(c, err)
		return
	}
	jsonapi.WriteDocument(c, status, welcomeResource(user, state))
}

func welcomeResource(user *models.User, state repository.AccountWelcomeState) jsonapi.Resource[AccountWelcomeAttributes] {
	attrs := AccountWelcomeAttributes{Active: state.Active, Tools: []string{}}
	if state.Welcome != nil {
		attrs.Variant, attrs.Step = &state.Welcome.Variant, &state.Welcome.Step
		if state.Welcome.Tools != "" {
			attrs.Tools = strings.Split(state.Welcome.Tools, ",")
		}
	}
	var rels AccountWelcomeRelationships
	if state.OrganizationName != "" {
		rels.Organization = jsonapi.ToOne(state.OrganizationName, organizationsType)
	}
	return jsonapi.Resource[AccountWelcomeAttributes]{ID: user.ID.String(), Type: accountWelcomesType, Attributes: attrs, Relationships: rels}
}

func writeWelcomeError(c *gin.Context, err error) {
	for _, conflict := range []error{repository.ErrWelcomeNotNeeded, repository.ErrWelcomeNotStarted, repository.ErrWelcomeMovedOn} {
		if errors.Is(err, conflict) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", conflict.Error())
			return
		}
	}
	logger.Warnf("Welcome page: %v", err)
	jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not read or save the welcome page")
}

// WelcomeResultsAttributes compares the presentations of the welcome page. It holds counts only.
type WelcomeResultsAttributes struct {
	Variants []WelcomeVariantResult `json:"variants"`
}

// WelcomeVariantResult is how one presentation did, over the people who got it by chance and without
// an invitation.
type WelcomeVariantResult struct {
	Variant             string `json:"variant"`
	Started             int64  `json:"started"`
	CreatedOrganization int64  `json:"created-organization"`
	Finished            int64  `json:"finished"`
	ConnectedGit        int64  `json:"connected-git"`
	Invited             int64  `json:"invited"`
	// MedianSecondsToOrganization is null while nobody created an organization.
	MedianSecondsToOrganization *float64 `json:"median-seconds-to-organization"`
}

// Results compares the presentations, for platform administrators only.
// GET /api/v2/admin/welcome-results
func (h *AccountWelcomeHandler) Results(c *gin.Context) {
	if _, ok := h.admins.Require(c); !ok {
		return
	}
	results, err := h.welcomes.Results(c.Request.Context())
	if err != nil {
		writeWelcomeError(c, err)
		return
	}
	attrs := WelcomeResultsAttributes{Variants: make([]WelcomeVariantResult, len(results))}
	for i, result := range results {
		attrs.Variants[i] = WelcomeVariantResult(result)
	}
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[WelcomeResultsAttributes]{ID: "platform", Type: "welcome-results", Attributes: attrs})
}
