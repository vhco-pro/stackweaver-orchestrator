// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// IdentityBindingAttributes is an identity binding on the wire (#933, D8, D15): the mechanism and
// the ServiceAccount a customer pool's job pods run as. declared-externally, external-manager,
// object-present and reported-at are what the pool's launcher last reported, read-only.
type IdentityBindingAttributes struct {
	Name           string            `json:"name"`
	Mechanism      string            `json:"mechanism"`
	ServiceAccount string            `json:"service-account"`
	Annotations    map[string]string `json:"annotations"`
	PerJobSA       bool              `json:"per-job-sa"`
	Reference      bool              `json:"reference"`
	// AzureSubscriptionID is the subscription jobs that run as an Azure binding get, empty when unset.
	AzureSubscriptionID string  `json:"azure-subscription-id"`
	DeclaredExternally  bool    `json:"declared-externally"`
	ExternalManager     string  `json:"external-manager"`
	ObjectPresent       *bool   `json:"object-present"`
	ReportedAt          *string `json:"reported-at"`
	CreatedAt           string  `json:"created-at"`
}

// IdentityBindingRelationships names the binding's pool.
type IdentityBindingRelationships struct {
	AgentPool jsonapi.Relationship `json:"agent-pool"`
}

// IdentityBindingListMeta is the meta of a list of bindings. Capabilities names the optional
// attributes a binding takes, so a client can tell before a pool has any binding (#1600, D3).
type IdentityBindingListMeta struct {
	jsonapi.PaginationMeta
	Capabilities []string `json:"capabilities"`
}

func newIdentityBindingListMeta(page, size int, total int64) IdentityBindingListMeta {
	return IdentityBindingListMeta{PaginationMeta: jsonapi.NewPaginationMeta(page, size, total), Capabilities: []string{"azure-subscription-id"}}
}

type identityBindingRequest struct {
	Data identityBindingData `json:"data"`
}

type identityBindingData struct {
	Type       string `json:"type"`
	Attributes struct {
		Name                *string            `json:"name"`
		Mechanism           *string            `json:"mechanism"`
		ServiceAccount      *string            `json:"service-account"`
		Annotations         *map[string]string `json:"annotations"`
		PerJobSA            *bool              `json:"per-job-sa"`
		Reference           *bool              `json:"reference"`
		AzureSubscriptionID *string            `json:"azure-subscription-id" doc:"The Azure subscription, a UUID, that jobs running as the binding get unless they bring an Azure identity or a subscription of their own. Only for the mechanism azure-workload-identity. An empty string clears it. Omitted or null leaves it unset on a create and keeps it on an update."`
	} `json:"attributes"`
}

type updateIdentityBindingRequest struct {
	Data struct {
		identityBindingData
		ID string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
	} `json:"data"`
}

// OrganizationIdentityBindingAttributes is one entry of an organization's binding list (#1113,
// D3): a binding's attributes, plus whether it is the hosted binding and whether the deployment's
// configuration defines it, both read-only.
type OrganizationIdentityBindingAttributes struct {
	IdentityBindingAttributes
	AgentPoolName     string `json:"agent-pool-name"`
	Hosted            bool   `json:"hosted"`
	DeploymentManaged bool   `json:"deployment-managed"`
}

// IdentityBindingHandler serves the identity bindings of customer pools and the organization's
// list, which also holds the hosted binding.
type IdentityBindingHandler struct {
	poolRepo    *repository.AgentPoolRepository
	bindings    *repository.IdentityBindingRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
}

// SetOrganizations sets the repository the organization's binding list resolves its name with.
func (h *IdentityBindingHandler) SetOrganizations(orgRepo *repository.OrganizationRepository) {
	h.orgRepo = orgRepo
}

// ListOrganization lists the organization's customer bindings and then the configured hosted
// binding, each with its pool and pool name, paged by page[size] and page[number] (#1113, D3, D5).
// Reading needs membership, as the per-pool list does.
// filter[inventory]=<id> narrows it to the hosted binding and the bindings of pools that inventory
// may use; an inventory of another organization, or one the caller may not read, answers 404
// before anything is filtered or counted.
//
// GET /api/v2/organizations/:name/identity-bindings
func (h *IdentityBindingHandler) ListOrganization(c *gin.Context) {
	if h.orgRepo == nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	org, err := h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if !h.access(c, org.ID, false, "Organization not found") {
		return
	}
	var inventory *models.AnsibleInventory
	if raw := c.Query("filter[inventory]"); raw != "" {
		var ok bool
		if inventory, ok = h.readableInventory(c, org.ID, raw); !ok {
			return
		}
	}
	list, err := h.bindings.ListByOrganization(org.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	hosted, err := h.bindings.Hosted(org.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	if hosted != nil {
		list = append(list, *hosted)
	}
	poolIDs := make([]uuid.UUID, 0, len(list))
	for i := range list {
		poolIDs = append(poolIDs, list[i].AgentPoolID)
	}
	pools, err := h.bindings.Pools(poolIDs)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	out := make([]jsonapi.Resource[OrganizationIdentityBindingAttributes], 0, len(list))
	for i := range list {
		b := &list[i]
		pool := pools[b.AgentPoolID]
		if inventory != nil && !b.DeploymentManaged && (pool == nil || !pool.AllowsInventory(inventory.ProjectID)) {
			continue
		}
		r := identityBindingResource(b)
		attrs := OrganizationIdentityBindingAttributes{IdentityBindingAttributes: r.Attributes, Hosted: b.DeploymentManaged, DeploymentManaged: b.DeploymentManaged}
		if pool != nil {
			attrs.AgentPoolName = pool.Name
		}
		if b.DeploymentManaged {
			attrs.CreatedAt = ""
		}
		out = append(out, jsonapi.Resource[OrganizationIdentityBindingAttributes]{ID: r.ID, Type: r.Type, Attributes: attrs, Relationships: r.Relationships})
	}
	page, size := jsonapi.PageParams(c, 20, 100)
	total := len(out)
	start := min(jsonapi.Offset(page, size), total)
	end := min(start+size, total)
	jsonapi.WriteDocumentMeta(c, http.StatusOK, out[start:end], newIdentityBindingListMeta(page, size, int64(total)))
}

// readableInventory loads filter[inventory]: an inventory of the organization the caller may read.
// Anything else, a malformed id included, answers 404 as an unknown inventory does.
func (h *IdentityBindingHandler) readableInventory(c *gin.Context, orgID uuid.UUID, raw string) (*models.AnsibleInventory, bool) {
	notFound := func() (*models.AnsibleInventory, bool) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Inventory not found")
		return nil, false
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return notFound()
	}
	inv, err := h.bindings.OrganizationInventory(orgID, id)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return notFound()
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	var readable bool
	if inv.ProjectID != nil {
		readable, err = h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), user.ID, rbac.ResourceTypeAnsibleInventory, inv.ID.String(), rbac.PermissionAnsibleInventoryRead, inv.ProjectID)
	} else {
		readable, err = h.rbacService.CheckOrgReadAnsible(c.Request.Context(), user.ID, orgID)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return nil, false
	}
	if !readable {
		return notFound()
	}
	return inv, true
}

// NewIdentityBindingHandler builds the handler.
func NewIdentityBindingHandler(poolRepo *repository.AgentPoolRepository, bindings *repository.IdentityBindingRepository, authService *auth.Service, rbacService *rbac.Service) *IdentityBindingHandler {
	return &IdentityBindingHandler{poolRepo: poolRepo, bindings: bindings, authService: authService, rbacService: rbacService}
}

func identityBindingResource(b *models.IdentityBinding) jsonapi.Resource[IdentityBindingAttributes] {
	ann := map[string]string{}
	for k, v := range b.Annotations {
		if s, ok := v.(string); ok {
			ann[k] = s
		}
	}
	return jsonapi.Resource[IdentityBindingAttributes]{
		ID:   b.ID.String(),
		Type: "identity-bindings",
		Attributes: IdentityBindingAttributes{
			Name: b.Name, Mechanism: b.Mechanism, ServiceAccount: b.ServiceAccount, Annotations: ann,
			PerJobSA: b.PerJobSA, Reference: b.Reference, AzureSubscriptionID: b.AzureSubscriptionID, DeclaredExternally: b.DeclaredExternally,
			ExternalManager: b.ExternalManager, ObjectPresent: b.ObjectPresent, ReportedAt: jsonapi.FormatTimePtr(b.ReportedAt), CreatedAt: jsonapi.FormatTime(b.CreatedAt),
		},
		Relationships: IdentityBindingRelationships{AgentPool: jsonapi.ToOne(b.AgentPoolID.String(), "agent-pools")},
	}
}

// access checks the caller's right on the organization: manage for writes, membership for reads.
func (h *IdentityBindingHandler) access(c *gin.Context, orgID uuid.UUID, write bool, missing string) bool {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return false
	}
	var ok bool
	if write {
		ok, err = h.rbacService.CheckOrgManageAgentPools(c.Request.Context(), user.ID, orgID)
	} else {
		ok, err = h.rbacService.UserInOrg(c.Request.Context(), user.ID, orgID)
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	if !ok {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, orgID, "You do not have permission to manage this pool's identity bindings", missing)
		return false
	}
	return true
}

func (h *IdentityBindingHandler) pool(c *gin.Context) (*models.AgentPool, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Agent pool not found")
		return nil, false
	}
	// Hosted pools offer no binding: their jobs use the platform identity (D8, D9).
	pool, err := h.poolRepo.GetCustomerByID(id, false)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Agent pool not found")
		return nil, false
	}
	return pool, true
}

func (h *IdentityBindingHandler) binding(c *gin.Context) (*models.IdentityBinding, bool) {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Identity binding not found")
		return nil, false
	}
	b, err := h.bindings.GetByID(id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Identity binding not found")
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return nil, false
	}
	return b, true
}

// serviceAccountName is a DNS-1123 subdomain, the form a ServiceAccount name takes.
var serviceAccountName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// bindingName is a binding's own name: letters, digits, '.', '_' and '-', starting with a letter or
// digit, like the other names of the platform.
var bindingName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// annotationKeyName is the name part of a Kubernetes annotation key: at most 63 characters,
// alphanumeric at both ends, with '-', '_' and '.' between.
var annotationKeyName = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

// Annotation values the launcher puts on a created ServiceAccount, each checked for its form:
// IRSA's IAM role ARN in any partition, and Entra Workload ID's application client id.
var (
	iamRoleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]+:role/\S+$`)
	azureUUID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// requiredAnnotations is the ServiceAccount annotation each mechanism cannot work without (#933,
// D5): the role IRSA assumes and the application Entra Workload ID federates with. EKS Pod
// Identity binds the role outside the ServiceAccount, and GKE Workload Identity Federation can
// grant the Kubernetes ServiceAccount directly, so neither requires one.
var requiredAnnotations = map[string]struct {
	key, form string
	valid     *regexp.Regexp
}{
	models.IdentityMechanismAWSIRSA:               {"eks.amazonaws.com/role-arn", "an IAM role ARN (arn:aws:iam::<account>:role/<name>)", iamRoleARN},
	models.IdentityMechanismAzureWorkloadIdentity: {"azure.workload.identity/client-id", "the application's client id (a UUID)", azureUUID},
}

// validAnnotationKey reports whether k is a Kubernetes annotation key: an optional DNS subdomain
// prefix and '/', then a name.
func validAnnotationKey(k string) bool {
	name := k
	if prefix, rest, hasPrefix := strings.Cut(k, "/"); hasPrefix {
		if prefix == "" || len(prefix) > 253 || !serviceAccountName.MatchString(prefix) {
			return false
		}
		name = rest
	}
	return len(name) <= 63 && annotationKeyName.MatchString(name)
}

// validateBinding returns the attribute of b that is invalid and the reason, or two empty strings.
func validateBinding(b *models.IdentityBinding) (attribute, reason string) {
	switch {
	case b.Name == "" || len(b.Name) > 100 || !bindingName.MatchString(b.Name):
		return "name", "name must be 1 to 100 letters, digits, '.', '_' or '-', starting with a letter or digit"
	case !slices.Contains(models.IdentityMechanisms, b.Mechanism):
		return "mechanism", "mechanism must be one of " + strings.Join(models.IdentityMechanisms, ", ")
	case len(b.ServiceAccount) > 253 || !serviceAccountName.MatchString(b.ServiceAccount):
		return "service-account", "service-account must be a Kubernetes ServiceAccount name (lowercase letters, digits, '-' and '.')"
	case b.AzureSubscriptionID != "" && b.Mechanism != models.IdentityMechanismAzureWorkloadIdentity:
		return "azure-subscription-id", "azure-subscription-id applies only to a binding whose mechanism is " + models.IdentityMechanismAzureWorkloadIdentity
	case b.AzureSubscriptionID != "" && !azureUUID.MatchString(b.AzureSubscriptionID):
		return "azure-subscription-id", "azure-subscription-id must be a subscription ID (a UUID)"
	}
	keys := make([]string, 0, len(b.Annotations))
	for k := range b.Annotations {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !validAnnotationKey(k) {
			return "annotations", fmt.Sprintf("annotation key %q is not a Kubernetes annotation key (an optional DNS prefix and '/', then up to 63 letters, digits, '-', '_' or '.')", k)
		}
	}
	// The launcher writes the annotations on an account it creates, a per-job clone included; a
	// referenced account carries its own where it is declared.
	if req, ok := requiredAnnotations[b.Mechanism]; ok && (!b.Reference || b.PerJobSA) {
		v, _ := b.Annotations[req.key].(string)
		if !req.valid.MatchString(strings.TrimSpace(v)) {
			return "annotations", fmt.Sprintf("a %s binding whose ServiceAccount Stackweaver creates needs the annotation %s, set to %s", b.Mechanism, req.key, req.form)
		}
	}
	return "", ""
}

// ValidateHostedBinding checks the hosted binding an operator configures (#1113, D3) with the
// rules of a customer binding, and always checks the mechanism's required annotation: the
// synthesized hosted binding is a reference binding, which validateBinding exempts, but its
// configuration is the one place the binding's client id or role is recorded. It returns the
// reason, or "" when the binding is valid.
func ValidateHostedBinding(b *models.IdentityBinding) string {
	if _, reason := validateBinding(b); reason != "" {
		return reason
	}
	if req, ok := requiredAnnotations[b.Mechanism]; ok {
		v, _ := b.Annotations[req.key].(string)
		if !req.valid.MatchString(strings.TrimSpace(v)) {
			return fmt.Sprintf("the hosted binding (%s) needs the annotation %s, set to %s", b.Mechanism, req.key, req.form)
		}
	}
	return ""
}

// clash refuses a create-mode binding whose ServiceAccount another manager holds, from the pool
// launcher's last report (Order 1 of D8, AC49a). It writes the 409 and returns true on a clash.
func (h *IdentityBindingHandler) clash(c *gin.Context, b *models.IdentityBinding) bool {
	if b.Reference {
		return false
	}
	obj, err := h.bindings.ExternalObject(b.AgentPoolID, "ServiceAccount", b.ServiceAccount)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return true
	}
	if obj != nil {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf(
			"%s exists in namespace %s and is managed by %s; reference it by name instead of creating it", obj.Name, obj.Namespace, obj.ExternalManager))
		return true
	}
	return false
}

// Create adds an identity binding to a customer pool.
//
// POST /api/v2/agent-pools/:id/identity-bindings
func (h *IdentityBindingHandler) Create(c *gin.Context) {
	pool, ok := h.pool(c)
	if !ok || !h.access(c, pool.OrganizationID, true, "Agent pool not found") {
		return
	}
	var req identityBindingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	a := req.Data.Attributes
	b := &models.IdentityBinding{ID: uuid.New(), OrganizationID: pool.OrganizationID, AgentPoolID: pool.ID, Annotations: models.JSONB{}}
	applyBindingAttributes(b, a.Name, a.Mechanism, a.ServiceAccount, a.Annotations, a.PerJobSA, a.Reference, a.AzureSubscriptionID)
	if attribute, reason := validateBinding(b); reason != "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", attribute, reason)
		return
	}
	if h.clash(c, b) {
		return
	}
	if err := h.bindings.Create(b); err != nil {
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique") {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "the pool already has an identity binding of that name")
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	jsonapi.WriteDocument(c, http.StatusCreated, identityBindingResource(b))
}

func applyBindingAttributes(b *models.IdentityBinding, name, mechanism, sa *string, ann *map[string]string, perJob, reference *bool, subscription *string) {
	if name != nil {
		b.Name = strings.TrimSpace(*name)
	}
	if mechanism != nil {
		b.Mechanism = *mechanism
	}
	if sa != nil {
		b.ServiceAccount = strings.TrimSpace(*sa)
	}
	// An absent map is rendered as empty, so an empty echo should leave it alone.
	if ann != nil && (len(*ann) > 0 || len(b.Annotations) > 0) {
		b.Annotations = models.JSONB{}
		for k, v := range *ann {
			b.Annotations[k] = v
		}
	}
	if perJob != nil {
		b.PerJobSA = *perJob
	}
	if reference != nil {
		b.Reference = *reference
	}
	if subscription != nil {
		b.AzureSubscriptionID = strings.TrimSpace(*subscription)
	}
}

// List returns a pool's identity bindings, readable by the organization's members.
//
// GET /api/v2/agent-pools/:id/identity-bindings
func (h *IdentityBindingHandler) List(c *gin.Context) {
	pool, ok := h.pool(c)
	if !ok || !h.access(c, pool.OrganizationID, false, "Agent pool not found") {
		return
	}
	list, err := h.bindings.ListByPool(pool.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	data := make([]jsonapi.Resource[IdentityBindingAttributes], 0, len(list))
	for i := range list {
		data = append(data, identityBindingResource(&list[i]))
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, newIdentityBindingListMeta(1, len(list), int64(len(list))))
}

// Get reads one identity binding.
//
// GET /api/v2/identity-bindings/:id
func (h *IdentityBindingHandler) Get(c *gin.Context) {
	b, ok := h.binding(c)
	if !ok || !h.access(c, b.OrganizationID, false, "Identity binding not found") {
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, identityBindingResource(b))
}

// Update changes a binding. Once its pool's launcher reported its ServiceAccount as managed outside
// Stackweaver, its Kubernetes fields are read-only (AC49b); its name and its Azure
// subscription stay Stackweaver's.
//
// PATCH /api/v2/identity-bindings/:id
func (h *IdentityBindingHandler) Update(c *gin.Context) {
	b, ok := h.binding(c)
	if !ok || !h.access(c, b.OrganizationID, true, "Identity binding not found") {
		return
	}
	var req updateIdentityBindingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, b.ID) {
		return
	}
	a := req.Data.Attributes
	loaded := *b
	applyBindingAttributes(b, a.Name, a.Mechanism, a.ServiceAccount, a.Annotations, a.PerJobSA, a.Reference, a.AzureSubscriptionID)
	if attribute, reason := validateBinding(b); reason != "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", attribute, reason)
		return
	}
	if (b.ServiceAccount != loaded.ServiceAccount || b.Reference != loaded.Reference) && h.clash(c, b) {
		return
	}
	if err := h.bindings.Update(&loaded, b); err != nil {
		if loaded.DeclaredExternally && errors.Is(err, repository.ErrExternallyManaged) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("the binding's ServiceAccount is declared outside Stackweaver (%s); change it where it is declared", loaded.ExternalManager))
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, identityBindingResource(b))
}

// Delete removes a binding, and clears it from every level that selected it. A binding declared
// outside Stackweaver is refused (AC49b): its object belongs to its manager.
//
// DELETE /api/v2/identity-bindings/:id
func (h *IdentityBindingHandler) Delete(c *gin.Context) {
	b, ok := h.binding(c)
	if !ok || !h.access(c, b.OrganizationID, true, "Identity binding not found") {
		return
	}
	if b.DeclaredExternally && !b.Reference {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("the binding's ServiceAccount is declared outside Stackweaver (%s); remove it there, or reference it instead", b.ExternalManager))
		return
	}
	if err := h.bindings.Delete(b.ID); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	c.Status(http.StatusNoContent)
}
