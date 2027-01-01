// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

type OrganizationHandlerV2 struct {
	orgRepo         *repository.OrganizationRepository
	teamRepo        *repository.TeamRepository
	projectRepo     *repository.ProjectRepository
	agentPoolRepo   *repository.AgentPoolRepository
	authService     *auth.Service
	activityService *activity.Service
	rbacService     *rbac.Service
	db              *gorm.DB
	// recorder writes the organization's create, update and delete events; nil records nothing.
	recorder coreaudit.Recorder
	// admins carries the installation's organization-creation setting; nil means everyone.
	admins *platformadmin.Service
}

// SetPlatformAdmin gives Create the installation's organization-creation setting (#132, D6).
func (h *OrganizationHandlerV2) SetPlatformAdmin(admins *platformadmin.Service) {
	h.admins = admins
}

func NewOrganizationHandlerV2(orgRepo *repository.OrganizationRepository, teamRepo *repository.TeamRepository, projectRepo *repository.ProjectRepository, agentPoolRepo *repository.AgentPoolRepository, authService *auth.Service, activityService *activity.Service, rbacService *rbac.Service, db *gorm.DB) *OrganizationHandlerV2 {
	h := &OrganizationHandlerV2{
		orgRepo:         orgRepo,
		teamRepo:        teamRepo,
		projectRepo:     projectRepo,
		agentPoolRepo:   agentPoolRepo,
		authService:     authService,
		activityService: activityService,
		rbacService:     rbacService,
		db:              db,
	}
	if db != nil {
		h.recorder = audit.New(db)
	}
	return h
}

// OrganizationAttributes contains TFE-compatible organization attributes
type OrganizationAttributes struct {
	Name                   string `json:"name"`
	Email                  string `json:"email"`
	Description            string `json:"description"`
	CollaboratorAuthPolicy string `json:"collaborator-auth-policy"` // password or two_factor_mandatory
	CostEstimationEnabled  *bool  `json:"cost-estimation-enabled"`  // pointer to distinguish unset from false
	// DefaultTerraformVersion is the organization's default OpenTofu version: on PATCH null clears it
	// back to the installation default, absent or "" keeps it (#1069, Q4).
	DefaultTerraformVersion jsonapi.Nullable[string] `json:"default-terraform-version"`
	// Org-wide retention for finished Ansible jobs (0 = keep forever).
	DeletionRetentionDays   *int    `json:"deletion-retention-days"`
	AnsibleJobRetentionDays *int    `json:"ansible-job-retention-days"`
	AnsibleAdHocModules     *string `json:"ansible-adhoc-modules" doc:"The modules Run Command may run, separated by commas. Empty means the default list. A module that writes files also lets its users read files, through diff mode."`
	// DefaultExecutionMode is the org-wide default workspace execution mode
	// (tfe_organization_default_settings): remote|agent|local.
	DefaultExecutionMode *string `json:"default-execution-mode"`
	// RunTimeout is a Stackweaver extension: the organization's level of the run timeout, in
	// seconds, inherited by workspaces and job templates whose own level and project set none.
	RunTimeout       *int                            `json:"run-timeout"`
	ProviderLockMode terraform.ProviderLockModeInput `json:"provider-lock-mode,omitempty" doc:"Use inherit, update or readonly."`
	// Stackweaver extensions (#933, D6, D7, D8): the organization's run images, one per engine, its
	// identity binding (null or empty clears either) and its cache bound in bytes (zero is the deployment's).
	TofuRunImageID       jsonapi.Nullable[string] `json:"tofu-run-image-id"`
	AnsibleRunImageID    jsonapi.Nullable[string] `json:"ansible-run-image-id"`
	IdentityBindingID    jsonapi.Nullable[string] `json:"identity-binding-id"`
	CacheSizeLimit       *int64                   `json:"cache-size-limit"`
	RegistryStorageLimit jsonapi.Nullable[int64]  `json:"registry-storage-limit" doc:"Storage limit in bytes. Set with PATCH after creating the organization. Zero uses the deployment default."`
	// AllowStoredVCSCredentialsOnAgentPools is a Stackweaver extension (#1113, Q13): whether file
	// syncs of inventories whose VCS connection holds a stored credential may run on agent pools.
	AllowStoredVCSCredentialsOnAgentPools *bool `json:"allow-stored-vcs-credentials-on-agent-pools"`

	// tfe_organization policy flags (all optional pointers so PATCH can distinguish unset from
	// false). See the tfe_organization spec doc for the runtime each one drives.
	UserTokensEnabled                                 *bool `json:"user-tokens-enabled"`
	AllowForceDeleteWorkspaces                        *bool `json:"allow-force-delete-workspaces"`
	AssessmentsEnforced                               *bool `json:"assessments-enforced"`
	SpeculativePlanManagementEnabled                  *bool `json:"speculative-plan-management-enabled"`
	AggregatedCommitStatusEnabled                     *bool `json:"aggregated-commit-status-enabled"`
	SendPassingStatusesForUntriggeredSpeculativePlans *bool `json:"send-passing-statuses-for-untriggered-speculative-plans"`
}

// applyOrgPolicyAttributes copies the tfe_organization policy flags from a request onto the org
// (nil = leave unchanged) and enforces the TFE invariant that aggregated commit statuses and
// passing-statuses-for-untriggered-plans are mutually exclusive. Returns an error detail and false
// when the resulting state is invalid.
func applyOrgPolicyAttributes(org *models.Organization, attrs *OrganizationAttributes) (string, bool) {
	if attrs.UserTokensEnabled != nil {
		org.UserTokensEnabled = attrs.UserTokensEnabled
	}
	if attrs.AllowForceDeleteWorkspaces != nil {
		org.AllowForceDeleteWorkspaces = *attrs.AllowForceDeleteWorkspaces
	}
	if attrs.AssessmentsEnforced != nil {
		org.AssessmentsEnforced = *attrs.AssessmentsEnforced
	}
	if attrs.SpeculativePlanManagementEnabled != nil {
		org.SpeculativePlanManagementEnabled = attrs.SpeculativePlanManagementEnabled
	}
	if attrs.AggregatedCommitStatusEnabled != nil {
		org.AggregatedCommitStatusEnabled = *attrs.AggregatedCommitStatusEnabled
	}
	if attrs.SendPassingStatusesForUntriggeredSpeculativePlans != nil {
		org.SendPassingStatusesForUntriggeredSpeculativePlans = *attrs.SendPassingStatusesForUntriggeredSpeculativePlans
	}
	// TFE rule (go-tfe): aggregated commit statuses require send-passing-statuses to be false.
	if org.AggregatedCommitStatusEnabled && org.SendPassingStatusesForUntriggeredSpeculativePlans {
		return "aggregated-commit-status-enabled requires send-passing-statuses-for-untriggered-speculative-plans to be false", false
	}
	return "", true
}

// defaultAnsibleJobRetentionDays is the retention a new organization gets when the create request
// carries no ansible-job-retention-days. The model has no column default (see models.Organization),
// so this is the one place the number lives.
const defaultAnsibleJobRetentionDays = 90

// applyAnsibleJobRetentionDays copies ansible-job-retention-days from a request onto the
// organization. Create and Update share it so the attribute has one rule: zero is a value (finished
// jobs are kept forever), an absent attribute changes nothing, and a negative number is not a
// retention, so it changes nothing either.
func applyAnsibleJobRetentionDays(org *models.Organization, days *int) {
	if days != nil && *days >= 0 {
		org.AnsibleJobRetentionDays = *days
	}
}

func applyDeletionRetentionDays(c *gin.Context, org *models.Organization, days *int) bool {
	if days == nil {
		return true
	}
	if *days < 1 || *days > 365 {
		jsonapi.WriteAttributeError(c, "Invalid deletion retention", "deletion-retention-days", "Enter a number of days from 1 to 365.")
		return false
	}
	org.DeletionRetentionDays = *days
	return true
}

// applyRunTimeout copies the run-timeout of a request onto an organization or a project: zero inherits
// the next level's, an absent attribute changes nothing, and a negative number or one above the
// operator's maximum is refused. It writes the 422, which points at the attribute, and returns false on
// a refusal.
func applyRunTimeout(c *gin.Context, title string, target, seconds *int) bool {
	if seconds == nil {
		return true
	}
	if detail := settings.CheckRunTimeout("run-timeout", *seconds, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
		jsonapi.WriteAttributeError(c, title, "run-timeout", detail)
		return false
	}
	*target = *seconds
	return true
}

// storageLimitCheck prepares the administrator verdict before the edit locks the organization.
// The returned check also allows lowering a limit an administrator raised, or resetting it.
func (h *OrganizationHandlerV2) storageLimitCheck(c *gin.Context, orgName, attribute string, bytes *int64, ceiling int64) func(int64) error {
	if bytes == nil || *bytes <= ceiling {
		return nil
	}
	reason := "no platform administrator verdict is configured"
	if h.admins != nil {
		var admin *models.User
		if admin, reason = h.admins.Check(c); admin != nil {
			return nil
		}
	}
	return func(stored int64) error {
		if *bytes <= stored {
			return nil
		}
		logger.Warnf("organization %s: refused %s above the deployment's: %s", orgName, attribute, reason)
		return fmt.Errorf("%s above the deployment's %d bytes is set by a platform administrator only", attribute, ceiling)
	}
}

const invalidCacheSizeLimit = "cache-size-limit must be zero (the deployment's) or a positive number of bytes"

// applyOrgLevelRefs sets the organization's run images and identity binding, answering
// a detail when one is invalid. Creating an organization sets none: it has no image or binding yet.
func (h *OrganizationHandlerV2) applyOrgLevelRefs(org *models.Organization, attrs *OrganizationAttributes) (string, bool, error) {
	if !attrs.TofuRunImageID.Present && !attrs.AnsibleRunImageID.Present && !attrs.IdentityBindingID.Present {
		return "", true, nil
	}
	refs := levelrefs.New(h.db)
	for _, ref := range []struct {
		kind string
		raw  *string
		dst  **uuid.UUID
	}{
		{models.RunImageKindTofu, attrs.TofuRunImageID.Pointer(), &org.TofuRunImageID},
		{models.RunImageKindAnsible, attrs.AnsibleRunImageID.Pointer(), &org.AnsibleRunImageID},
	} {
		id, set, err := refs.RunImage(org.ID, ref.kind, ref.raw)
		if err != nil {
			if errors.Is(err, levelrefs.ErrInvalid) {
				return err.Error(), false, nil
			}
			return "", false, err
		}
		if set {
			*ref.dst = id
		}
	}
	id, set, err := refs.IdentityBinding(org.ID, attrs.IdentityBindingID.Pointer())
	if err != nil {
		if errors.Is(err, levelrefs.ErrInvalid) {
			return err.Error(), false, nil
		}
		return "", false, err
	}
	if set {
		org.IdentityBindingID = id
	}
	return "", true, nil
}

// organizationsType is the JSON:API resource type both organization request documents must carry.
const organizationsType = "organizations"

// CreateOrganizationRequestV2 is the JSON:API document go-tfe marshals for
// OrganizationCreateOptions:
//
//	{"data": {"type": "organizations", "attributes": {"name": "...", "email": "..."}}}
//
// `data` is the only top-level member and it is required. Nothing in the tree rejects unknown
// JSON members, so without the binding tag a flat body would bind silently to zero values and
// reach the handler as an organization with no name.
type CreateOrganizationRequestV2 struct {
	Data *struct {
		Type       string                 `json:"type"`
		Attributes OrganizationAttributes `json:"attributes"`
	} `json:"data" binding:"required"`
}

// orgRelationships captures the relationships an organization update may carry.
//
// default-agent-pool is a RELATIONSHIP here, not an attribute: go-tfe declares it
// `jsonapi:"relation,default-agent-pool"` on OrganizationUpdateOptions. Note this differs from the
// project resource, which carries `default-agent-pool-id` as a plain attribute. The two are not
// symmetric on the wire, so do not "tidy" this into an attribute.
type orgRelationships struct {
	DefaultAgentPool *struct {
		Data *struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"data"`
	} `json:"default-agent-pool,omitempty"`
}

// UpdateOrganizationRequestV2 is the JSON:API document go-tfe marshals for
// OrganizationUpdateOptions: the same primary type as create, every attribute optional, and
// default-agent-pool as a relationship. `data` is required for the reason given on
// CreateOrganizationRequestV2.
type UpdateOrganizationRequestV2 struct {
	Data *struct {
		ID            string                       `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type          string                       `json:"type"`
		Attributes    organizationUpdateAttributes `json:"attributes"`
		Relationships *orgRelationships            `json:"relationships,omitempty"`
	} `json:"data" binding:"required"`
}

type organizationUpdateAttributes struct {
	OrganizationAttributes
	StorageQuota json.RawMessage `json:"storage-quota,omitempty" doc:"The organization endpoint refuses this attribute. Set it through the administrator organization route."`
}

// OrganizationPermissions is the static permission surface every organization reports.
// Constants on purpose: Stackweaver's team-based RBAC answers authorisation per request, and
// this block exists so TFE clients that read it see a self-managed-style "yes" rather than
// gating features off. Sentinel/SSO/subscription members stay false - no subsystem.
type OrganizationPermissions struct {
	CanUpdate                bool `json:"can-update"`
	CanDestroy               bool `json:"can-destroy"`
	CanAccessViaTeams        bool `json:"can-access-via-teams"`
	CanCreateModule          bool `json:"can-create-module"`
	CanCreateTeam            bool `json:"can-create-team"`
	CanCreateWorkspace       bool `json:"can-create-workspace"`
	CanManageUsers           bool `json:"can-manage-users"`
	CanManageSubscription    bool `json:"can-manage-subscription"`
	CanManageSSO             bool `json:"can-manage-sso"`
	CanUpdateOAuth           bool `json:"can-update-oauth"`
	CanUpdateSentinel        bool `json:"can-update-sentinel"`
	CanUpdateSSHKeys         bool `json:"can-update-ssh-keys"`
	CanUpdateAPIToken        bool `json:"can-update-api-token"`
	CanTraverse              bool `json:"can-traverse"`
	CanStartTrial            bool `json:"can-start-trial"`
	CanUpdateAgentPools      bool `json:"can-update-agent-pools"`
	CanManageTags            bool `json:"can-manage-tags"`
	CanManageVarsets         bool `json:"can-manage-varsets"`
	CanReadVarsets           bool `json:"can-read-varsets"`
	CanManagePublicModules   bool `json:"can-manage-public-modules"`
	CanCreateProvider        bool `json:"can-create-provider"`
	CanManagePublicProviders bool `json:"can-manage-public-providers"`
	CanCreateProject         bool `json:"can-create-project"`
	CanManageAssessments     bool `json:"can-manage-assessments"`
	// CanManageGitCredentials says whether the caller may manage Git credentials (manage VCS
	// settings). Unlike the constants around it, it is per caller, on single-organization responses;
	// lists report false. Its presence tells the UI that the API serves Git credentials.
	CanManageGitCredentials  bool `json:"can-manage-git-credentials"`
	CanReadAssessments       bool `json:"can-read-assessments"`
	CanViewExplorer          bool `json:"can-view-explorer"`
	CanDeployNoCodeModules   bool `json:"can-deploy-no-code-modules"`
	CanManagePolicies        bool `json:"can-manage-policies"`
	CanManagePolicyOverrides bool `json:"can-manage-policy-overrides"`
	CanManageRunTasks        bool `json:"can-manage-run-tasks"`
	CanReadRunTasks          bool `json:"can-read-run-tasks"`
	CanManageProjects        bool `json:"can-manage-projects"`
}

// OrganizationResponseAttributes is the TFE organizations attribute block (#760).
//
// Two defaulting rules used to live only in comments beside a map and now live beside the
// fields that carry them. CollaboratorAuthPolicy: an unset value reports "password".
// DefaultExecutionMode: an unset mode reports "remote", because
// tfe_organization_default_settings reads it back after every write and "" would show as
// drift on the provider's next plan. SessionTimeout and SessionRemember are always-null
// (sessions are Zitadel's), typed as *int so the members stay present as JSON null.
type OrganizationResponseAttributes struct {
	Name                                              string  `json:"name"`
	ExternalID                                        string  `json:"external-id"`
	CreatedAt                                         string  `json:"created-at"`
	UpdatedAt                                         string  `json:"updated-at"`
	Email                                             string  `json:"email"`
	SessionTimeout                                    *int    `json:"session-timeout"`
	SessionRemember                                   *int    `json:"session-remember"`
	CollaboratorAuthPolicy                            string  `json:"collaborator-auth-policy"`
	CostEstimationEnabled                             bool    `json:"cost-estimation-enabled"`
	DefaultTerraformVersion                           string  `json:"default-terraform-version"`
	DefaultExecutionMode                              string  `json:"default-execution-mode"`
	RunTimeout                                        int     `json:"run-timeout"`
	ProviderLockMode                                  string  `json:"provider-lock-mode"`
	TofuRunImageID                                    *string `json:"tofu-run-image-id"`
	AnsibleRunImageID                                 *string `json:"ansible-run-image-id"`
	IdentityBindingID                                 *string `json:"identity-binding-id"`
	CacheSizeLimit                                    int64   `json:"cache-size-limit"`
	RegistryStorageLimit                              int64   `json:"registry-storage-limit"`
	DeletionRetentionDays                             int     `json:"deletion-retention-days"`
	AnsibleJobRetentionDays                           int     `json:"ansible-job-retention-days"`
	AnsibleAdhocModules                               string  `json:"ansible-adhoc-modules"`
	AllowStoredVCSCredentialsOnAgentPools             bool    `json:"allow-stored-vcs-credentials-on-agent-pools"`
	SpeculativePlanManagementEnabled                  bool    `json:"speculative-plan-management-enabled"`
	AggregatedCommitStatusEnabled                     bool    `json:"aggregated-commit-status-enabled"`
	AssessmentsEnforced                               bool    `json:"assessments-enforced"`
	AllowForceDeleteWorkspaces                        bool    `json:"allow-force-delete-workspaces"`
	UserTokensEnabled                                 bool    `json:"user-tokens-enabled"`
	SendPassingStatusesForUntriggeredSpeculativePlans bool    `json:"send-passing-statuses-for-untriggered-speculative-plans"`
	// Declined surface (see the tfe_organization spec): echoed as drift-free constants.
	OwnersTeamSAMLRoleID string `json:"owners-team-saml-role-id"`
	EnforceHYOK          bool   `json:"enforce-hyok"`
	StacksEnabled        bool   `json:"stacks-enabled"`
	MaxTTLEnabled        bool   `json:"max-ttl-enabled"`
	TwoFactorConformant  bool   `json:"two-factor-conformant"`

	Permissions OrganizationPermissions `json:"permissions"`
}

// OrganizationResponseRelationships carries the two optional to-one relationships; both omit when
// unset, exactly as the map-based builder emitted them conditionally.
type OrganizationResponseRelationships struct {
	DefaultAgentPool *jsonapi.Relationship `json:"default-agent-pool,omitempty"`
	DefaultProject   *jsonapi.Relationship `json:"default-project,omitempty"`
}

// buildTFEOrganizationResponse builds a TFE-compatible organizations resource. TFE uses the
// name as the resource id; the uuid rides in external-id.
func buildTFEOrganizationResponse(org *models.Organization, defaultProjectID *uuid.UUID) jsonapi.Resource[OrganizationResponseAttributes] {
	collaboratorAuthPolicy := org.CollaboratorAuthPolicy
	if collaboratorAuthPolicy == "" {
		collaboratorAuthPolicy = "password"
	}
	defaultExecutionMode := org.DefaultExecutionMode
	if defaultExecutionMode == "" {
		defaultExecutionMode = "remote"
	}

	return jsonapi.Resource[OrganizationResponseAttributes]{
		ID:   org.Name,
		Type: "organizations",
		Attributes: OrganizationResponseAttributes{
			Name:                                  org.Name,
			ExternalID:                            org.ID.String(),
			CreatedAt:                             jsonapi.FormatTime(org.CreatedAt),
			UpdatedAt:                             jsonapi.FormatTime(org.UpdatedAt),
			Email:                                 org.Email,
			CollaboratorAuthPolicy:                collaboratorAuthPolicy,
			CostEstimationEnabled:                 org.CostEstimationEnabled,
			DefaultTerraformVersion:               org.DefaultTofuVersion,
			DefaultExecutionMode:                  defaultExecutionMode,
			RunTimeout:                            org.RunTimeout,
			ProviderLockMode:                      cmp.Or(org.ProviderLockMode, "inherit"),
			TofuRunImageID:                        levelrefs.UUIDString(org.TofuRunImageID),
			AnsibleRunImageID:                     levelrefs.UUIDString(org.AnsibleRunImageID),
			IdentityBindingID:                     levelrefs.UUIDString(org.IdentityBindingID),
			CacheSizeLimit:                        org.CacheSizeLimit,
			RegistryStorageLimit:                  org.RegistryStorageLimit,
			AnsibleJobRetentionDays:               org.AnsibleJobRetentionDays,
			DeletionRetentionDays:                 org.DeletionRetentionDays,
			AnsibleAdhocModules:                   org.AnsibleAdHocModules,
			AllowStoredVCSCredentialsOnAgentPools: org.AllowStoredVCSCredentialsOnAgentPools,
			SpeculativePlanManagementEnabled:      org.SpeculativePlanManagement(),
			AggregatedCommitStatusEnabled:         org.AggregatedCommitStatusEnabled,
			AssessmentsEnforced:                   org.AssessmentsEnforced,
			AllowForceDeleteWorkspaces:            org.AllowForceDeleteWorkspaces,
			UserTokensEnabled:                     org.UserTokensAllowed(),
			SendPassingStatusesForUntriggeredSpeculativePlans: org.SendPassingStatusesForUntriggeredSpeculativePlans,
			Permissions: OrganizationPermissions{
				CanUpdate: true, CanDestroy: true, CanAccessViaTeams: true,
				CanCreateModule: true, CanCreateTeam: true, CanCreateWorkspace: true,
				CanManageUsers: true, CanUpdateOAuth: true, CanUpdateSSHKeys: true,
				CanUpdateAPIToken: true, CanTraverse: true, CanUpdateAgentPools: true,
				CanManageTags: true, CanManageVarsets: true, CanReadVarsets: true,
				CanManagePublicModules: true, CanCreateProvider: true, CanCreateProject: true,
				CanManageAssessments: true, CanReadAssessments: true, CanViewExplorer: true,
				CanManagePolicies: true, CanManagePolicyOverrides: true,
				CanManageRunTasks: true, CanReadRunTasks: true, CanManageProjects: true,
			},
		},
		Relationships: orgRelationshipsResponse(org, defaultProjectID),
		Links:         jsonapi.SelfLink{Self: "/api/v2/organizations/" + org.Name},
	}
}

// applyOrgDefaultSettings validates and applies tfe_organization_default_settings onto an org,
// returning an error detail and false when the request is invalid.
//
// The rules mirror the project-level equivalent in projects.go, deliberately: these are the same two
// settings one level up the chain, and TFE enforces the same constraints at both levels.
func (h *OrganizationHandlerV2) applyOrgDefaultSettings(org *models.Organization, mode *string, rels *orgRelationships) (string, bool) {
	if mode != nil {
		switch *mode {
		case "remote", "agent", "local":
		default:
			return "default-execution-mode must be one of: remote, agent, local", false
		}
		org.DefaultExecutionMode = *mode
		// Leaving agent mode clears any stale default pool, so the org cannot report agent execution
		// against a pool it no longer uses.
		if *mode != "agent" {
			org.DefaultAgentPoolID = nil
		}
	}

	if rels != nil && rels.DefaultAgentPool != nil {
		// An explicit {"data": null} clears the default; a data object sets it.
		if rels.DefaultAgentPool.Data == nil || rels.DefaultAgentPool.Data.ID == "" {
			org.DefaultAgentPoolID = nil
		} else {
			poolID, err := uuid.Parse(rels.DefaultAgentPool.Data.ID)
			if err != nil {
				return "default-agent-pool id is not a valid ID", false
			}
			// Tenant safety: the pool must exist and belong to THIS organization, or an org could
			// point its default at another tenant's pool.
			pool, err := h.agentPoolRepo.GetCustomerByID(poolID, false)
			if err != nil || pool == nil || pool.OrganizationID != org.ID {
				return "default agent pool not found in this organization", false
			}
			org.DefaultAgentPoolID = &poolID
		}
	}

	// TFE requires an agent pool when the default execution mode is agent (the provider raises
	// "Default execution mode must be set to 'agent' when default_agent_pool_id is set" for the
	// inverse); reject the incoherent state rather than store a default that cannot dispatch.
	if org.DefaultExecutionMode == "agent" && org.DefaultAgentPoolID == nil {
		return "default-agent-pool is required when default-execution-mode is agent", false
	}

	return "", true
}

// orgRelationshipsResponse renders the organization's relationships. default-agent-pool is omitted
// entirely when unset: the provider maps a missing relation to a null default_agent_pool_id, whereas an
// explicit {"data": null} is equally valid JSON:API but noisier to no benefit. default-project is
// likewise omitted when the org has no "default" project (pre-bootstrap edge) - the provider
// nil-guards its read.
func orgRelationshipsResponse(org *models.Organization, defaultProjectID *uuid.UUID) OrganizationResponseRelationships {
	var rels OrganizationResponseRelationships
	if org.DefaultAgentPoolID != nil {
		r := jsonapi.ToOne(org.DefaultAgentPoolID.String(), "agent-pools")
		rels.DefaultAgentPool = &r
	}
	if defaultProjectID != nil {
		r := jsonapi.ToOne(defaultProjectID.String(), "projects")
		rels.DefaultProject = &r
	}
	return rels
}

// defaultProjectID resolves the org's "default" project for the default-project relationship
// (created by the org bootstrap; nil when absent).
func (h *OrganizationHandlerV2) defaultProjectID(org *models.Organization) *uuid.UUID {
	if h.projectRepo == nil {
		return nil
	}
	p, err := h.projectRepo.GetByOrganizationAndName(org.ID, "default")
	if err != nil || p == nil {
		return nil
	}
	return &p.ID
}

// List returns all organizations that the user is a member of
// GET /api/v2/organizations
func (h *OrganizationHandlerV2) List(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// List organizations where the user has at least one team (team-based access; tenant
	// isolation). An ORG-BOUND api-key is narrower still: it sees only its bound org - resolving
	// via the owning user would let an automation token scoped to one org enumerate every org its
	// owner belongs to.
	var orgs []models.Organization
	if kindVal, isToken := c.Get("token_kind"); isToken {
		if kind, _ := kindVal.(string); kind == models.APIKeyKindOrg {
			boundVal, _ := c.Get("token_org_id")
			boundOrg, ok := boundVal.(uuid.UUID)
			if !ok {
				jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "token is not bound to an organization")
				return
			}
			org, err := h.orgRepo.GetByID(boundOrg)
			if err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list organizations")
				return
			}
			orgs = []models.Organization{*org}
		}
	}
	if orgs == nil {
		var err error
		orgs, err = h.orgRepo.WithContext(c.Request.Context()).ListByUser(user.ID)
		if err != nil {
			logger.Errorf("Failed to list organizations for user %s: %v", user.ID, err)
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list organizations")
			return
		}
	}

	total := int64(len(orgs))

	// Apply pagination
	page, perPage := pagination.Parse(c, 20)
	if perPage > 100 {
		perPage = 100
	}
	offset := (page - 1) * perPage

	start := offset
	if start > len(orgs) {
		start = len(orgs)
	}
	end := start + perPage
	if end > len(orgs) {
		end = len(orgs)
	}

	var paginatedOrgs []models.Organization
	if start < len(orgs) {
		paginatedOrgs = orgs[start:end]
	}

	// TFE-compatible JSON:API list (go-tfe Organizations.List decodes JSON:API resource objects,
	// not raw model structs). The default-project relationship is omitted here (nil): the provider's
	// list path reads only names + external-ids, and resolving it per row would be an N+1 across the
	// page. The single-org GET still emits it.
	data := make([]jsonapi.Resource[OrganizationResponseAttributes], 0, len(paginatedOrgs))
	for i := range paginatedOrgs {
		data = append(data, buildTFEOrganizationResponse(&paginatedOrgs[i], nil))
	}

	// Full TFE pagination meta: go-tfe's multi-page loops advance via next-page, so it must be
	// present (a missing key decodes to 0 and would wedge a >1-page listing on page[number]=0).
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, perPage, total))
}

// Get returns a single organization by name to its members
// GET /api/v2/organizations/:name
// TFE-compatible JSON:API format
func (h *OrganizationHandlerV2) Get(c *gin.Context) {
	org, ok := memberOrganization(c, h.orgRepo, h.authService, h.rbacService)
	if !ok {
		return
	}

	// TFE-compatible JSON:API response
	jsonapi.WriteDocument(c, http.StatusOK, h.withCallerPermissions(c, buildTFEOrganizationResponse(org, h.defaultProjectID(org))))
}

// writeOrganizationNameRefused answers a create or rename whose name another organization holds (409)
// or held before (422, AUD-109), and reports whether err was one of those.
func writeOrganizationNameRefused(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, repository.ErrOrganizationNameReserved):
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Organization name is reserved and cannot be reused")
	case errors.Is(err, repository.ErrOrganizationNameTaken), repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Organization with this name already exists")
	default:
		return false
	}
	return true
}

// Create creates a new organization
// POST /api/v2/organizations
func (h *OrganizationHandlerV2) Create(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	if h.admins != nil && !h.admins.CanCreateOrganizations(c.Request.Context(), user) {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "organization creation is limited to platform administrators on this installation")
		return
	}

	var req CreateOrganizationRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		// A body without `data` (flat, empty, or not an object at all) gets the sentence that
		// names the expected document; gin's validator text names a Go struct field instead.
		if req.Data == nil {
			jsonapi.WriteDocumentRequired(c, organizationsType)
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != organizationsType {
		jsonapi.WriteWrongType(c, organizationsType, req.Data.Type)
		return
	}

	attrs := &req.Data.Attributes
	name := attrs.Name
	if attrs.RegistryStorageLimit.Present {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", "Set registry-storage-limit with PATCH after creating the organization.")
		return
	}
	description := attrs.Description // a Stackweaver extension; go-tfe neither sends nor reads it
	email := attrs.Email
	collaboratorAuthPolicy := "password" // Default per TFE spec
	// The TFE API's create table documents cost-estimation-enabled as "Defaults to false", and
	// go-tfe omits the attribute unless the caller sets it.
	costEstimationEnabled := false
	if attrs.CollaboratorAuthPolicy != "" {
		collaboratorAuthPolicy = attrs.CollaboratorAuthPolicy
	}
	if attrs.CostEstimationEnabled != nil {
		costEstimationEnabled = *attrs.CostEstimationEnabled
	}

	// Validate collaborator auth policy
	if collaboratorAuthPolicy != "password" && collaboratorAuthPolicy != "two_factor_mandatory" {
		collaboratorAuthPolicy = "password"
	}

	if !allowOrganizationName(c, name) {
		return
	}

	org := &models.Organization{
		Name:                   name,
		Description:            description,
		Email:                  email,
		CollaboratorAuthPolicy: collaboratorAuthPolicy,
		CostEstimationEnabled:  costEstimationEnabled,
		// A Stackweaver attribute (Terraform Enterprise has no Ansible settings), read on create
		// with the rule the update applies.
		AnsibleJobRetentionDays: defaultAnsibleJobRetentionDays,
		DeletionRetentionDays:   models.DefaultDeletionRetentionDays,
	}
	applyAnsibleJobRetentionDays(org, attrs.AnsibleJobRetentionDays)
	if !applyDeletionRetentionDays(c, org, attrs.DeletionRetentionDays) {
		return
	}
	if !terraform.ApplyProviderLockMode(c, &org.ProviderLockMode, attrs.ProviderLockMode, true) {
		return
	}
	if !applyRunTimeout(c, "Invalid Attribute", &org.RunTimeout, attrs.RunTimeout) {
		return
	}

	// tfe_organization policy flags (the stock provider creates with name+email only and PATCHes
	// the rest, but the wire contract accepts them on create too).
	if detail, ok := applyOrgPolicyAttributes(org, attrs); !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", detail)
		return
	}

	if err := h.orgRepo.Create(org); err != nil {
		if writeOrganizationNameRefused(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create organization")
		return
	}

	// Create default teams: "owners" and "viewers"
	if err := h.createDefaultTeams(org.ID); err != nil {
		logger.Errorf("Failed to create default teams for org %s: %v", org.ID, err)
		h.cleanupFailedOrgBootstrap(org.ID) // AUD-023: don't leave a half-built org
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to create default teams: %v", err))
		return
	}

	// Add creator to organization (no role - roles are deprecated)
	if err := h.orgRepo.AddCreator(org.ID, user.ID); err != nil {
		errStr := strings.ToLower(err.Error())
		// AUD-023: a benign "already a member" duplicate must CONTINUE the bootstrap (add to the
		// owners team, create the default project), not `return` out of the handler. The old code
		// returned here, which both skipped the rest of the bootstrap (half-built org) and sent no
		// HTTP response at all (an empty 200). Only a genuine failure aborts with a 500.
		isDuplicate := err == gorm.ErrDuplicatedKey ||
			strings.Contains(errStr, "duplicate key") ||
			strings.Contains(errStr, "unique constraint") ||
			strings.Contains(errStr, "idx_org_user")
		switch {
		case isDuplicate:
			logger.Warnf("User %s is already a member of org %s; continuing bootstrap", user.ID, org.ID)
		case strings.Contains(errStr, "foreign key") || strings.Contains(errStr, "violates foreign key constraint"):
			logger.Errorf("Failed to add member %s to org %s: %v", user.ID, org.ID, err)
			h.cleanupFailedOrgBootstrap(org.ID) // AUD-023
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to add user to organization: user record not found. Please contact support.")
			return
		default:
			logger.Errorf("Failed to add member %s to org %s: %v", user.ID, org.ID, err)
			h.cleanupFailedOrgBootstrap(org.ID) // AUD-023
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to add member: %v", err))
			return
		}
	}

	// Add creator to "owners" team (replaces old admin role)
	ownersTeam, err := h.teamRepo.GetByName(org.ID, "owners")
	if err != nil {
		logger.Errorf("Failed to find owners team for org %s: %v", org.ID, err)
		h.cleanupFailedOrgBootstrap(org.ID) // AUD-023
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to find owners team: %v", err))
		return
	}
	if err := h.teamRepo.AddMember(ownersTeam.ID, user.ID); err != nil {
		logger.Errorf("Failed to add member %s to owners team %s: %v", user.ID, ownersTeam.ID, err)
		h.cleanupFailedOrgBootstrap(org.ID) // AUD-023
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to add creator to owners team: %v", err))
		return
	}

	// Create default project and grant owners team access
	// This ensures the creator has access to the default project via team project access
	if err := h.createDefaultProject(org.ID, ownersTeam.ID); err != nil {
		logger.Errorf("Failed to create default project for org %s: %v", org.ID, err)
		h.cleanupFailedOrgBootstrap(org.ID) // AUD-023
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", fmt.Sprintf("Failed to create default project: %v", err))
		return
	}

	// No default OpenTofu version is stored: an organization that sets none follows the
	// installation default (#1069, D2).

	// Record the create once the whole bootstrap has succeeded, with the ID the insert allocated.
	if h.recorder != nil {
		ev := audit.ResourceEvent("create", "organization", org.ID.String(), org.Name, nil, audit.Scope{OrganizationID: &org.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "create organization", err)
		}
	}

	// Return TFE-compatible JSON:API response
	jsonapi.WriteDocument(c, http.StatusCreated, h.withCallerPermissions(c, buildTFEOrganizationResponse(org, h.defaultProjectID(org))))
}

// Update updates an organization by name
// PATCH /api/v2/organizations/:name
func (h *OrganizationHandlerV2) Update(c *gin.Context) {
	name := c.Param("name")

	org, err := h.orgRepo.GetByName(name)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	// AUD-151: organization settings are the owners' alone, as in TFE and as in Delete. JWT/browser
	// identities bypass the org-resolution wall, so this check is what keeps every other user out.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	owner, err := h.rbacService.IsOrgOwner(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !owner {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to update this organization. Organization settings require membership in the 'owners' team.")
		return
	}

	// The body is read only after the caller is authorised, so an outsider learns nothing about
	// what this endpoint accepts: a 403 always wins over a 400.
	var req UpdateOrganizationRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		if req.Data == nil {
			jsonapi.WriteDocumentRequired(c, organizationsType)
			return
		}
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != organizationsType {
		jsonapi.WriteWrongType(c, organizationsType, req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchID(c, req.Data.ID, name, "resource") {
		return
	}

	// The edit is made on a copy: only what it changes is written (OrganizationRepository.Update).
	loaded := *org

	if req.Data.Attributes.StorageQuota != nil {
		jsonapi.WriteAttributeError(c, "Invalid Attribute", "storage-quota", "Only a platform administrator can set the storage quota")
		return
	}
	attrs := &req.Data.Attributes.OrganizationAttributes
	newName := attrs.Name
	newDescription := attrs.Description
	newEmail := attrs.Email
	newCollaboratorAuthPolicy := attrs.CollaboratorAuthPolicy
	newCostEstimationEnabled := attrs.CostEstimationEnabled
	newDefaultTerraformVersion := attrs.DefaultTerraformVersion
	newAnsibleAdHocModules := attrs.AnsibleAdHocModules

	previousName := org.Name
	if newName != "" && newName != previousName {
		if !allowOrganizationName(c, newName) {
			return
		}
		org.Name = newName
	}
	if newDescription != "" {
		org.Description = newDescription
	}
	if newEmail != "" {
		org.Email = newEmail
	}
	if newCollaboratorAuthPolicy != "" {
		// Validate collaborator auth policy
		if newCollaboratorAuthPolicy == "password" || newCollaboratorAuthPolicy == "two_factor_mandatory" {
			org.CollaboratorAuthPolicy = newCollaboratorAuthPolicy
		}
	}
	if newCostEstimationEnabled != nil {
		org.CostEstimationEnabled = *newCostEstimationEnabled
	}
	// null clears the default back to the installation default; absent or "" keeps it (#1069, Q4).
	switch v := newDefaultTerraformVersion; {
	case v.Null:
		org.DefaultTofuVersion = ""
	case v.Present && v.Value != "":
		org.DefaultTofuVersion = v.Value
	}
	applyAnsibleJobRetentionDays(org, attrs.AnsibleJobRetentionDays)
	if !applyDeletionRetentionDays(c, org, attrs.DeletionRetentionDays) {
		return
	}
	if !terraform.ApplyProviderLockMode(c, &org.ProviderLockMode, attrs.ProviderLockMode, true) {
		return
	}
	if !applyRunTimeout(c, "Invalid Attribute", &org.RunTimeout, attrs.RunTimeout) {
		return
	}
	if attrs.CacheSizeLimit != nil && *attrs.CacheSizeLimit < 0 {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", invalidCacheSizeLimit)
		return
	}
	var registryStorageLimit *int64
	if !attrs.RegistryStorageLimit.Null {
		registryStorageLimit = attrs.RegistryStorageLimit.Pointer()
	}
	if registryStorageLimit != nil && *registryStorageLimit < 0 {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", invalidRegistryStorageLimit)
		return
	}
	if detail, ok, err := h.applyOrgLevelRefs(org, attrs); err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	} else if !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", detail)
		return
	}
	if newAnsibleAdHocModules != nil {
		org.AnsibleAdHocModules = *newAnsibleAdHocModules
	}
	if attrs.AllowStoredVCSCredentialsOnAgentPools != nil {
		org.AllowStoredVCSCredentialsOnAgentPools = *attrs.AllowStoredVCSCredentialsOnAgentPools
	}

	// tfe_organization_default_settings: the org-wide execution defaults.
	if detail, ok := h.applyOrgDefaultSettings(org, attrs.DefaultExecutionMode, req.Data.Relationships); !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", detail)
		return
	}
	// tfe_organization policy flags (pointer semantics: only supplied attributes change).
	if detail, ok := applyOrgPolicyAttributes(org, attrs); !ok {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Invalid Attribute", detail)
		return
	}

	// AUD-109: a rename passes the same permanent-reservation check as Create, so an
	// org cannot be renamed onto a deleted org's name; same 422 as Create.
	var limitRefusal error
	edit := repository.OrganizationEdit{
		DecidesStoredCredentials: attrs.AllowStoredVCSCredentialsOnAgentPools != nil,
		DecidesRetention:         attrs.DeletionRetentionDays != nil,
		CacheSizeLimit:           attrs.CacheSizeLimit,
		RegistryStorageLimit:     registryStorageLimit,
	}
	if check := h.storageLimitCheck(c, org.Name, "cache-size-limit", attrs.CacheSizeLimit, settings.DeploymentCacheSizeLimit(os.Getenv)); check != nil {
		edit.ValidateCacheSizeLimit = func(stored int64) error {
			limitRefusal = check(stored)
			return limitRefusal
		}
	}
	if check := h.storageLimitCheck(c, org.Name, "registry-storage-limit", registryStorageLimit, settings.DeploymentRegistryStorageLimit(os.Getenv)); check != nil {
		edit.ValidateRegistryStorageLimit = func(stored int64) error {
			limitRefusal = check(stored)
			return limitRefusal
		}
	}
	if err := h.orgRepo.WithContext(c.Request.Context()).UpdateSettings(&loaded, org, edit); err != nil {
		if limitRefusal != nil {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", limitRefusal.Error())
			return
		}
		if apierror.StateMutationConflict(c, err) {
			return
		}
		if writeOrganizationNameRefused(c, err) {
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) { // deleted since it was loaded
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update organization")
		return
	}

	// Record the committed update.
	if h.recorder != nil {
		changes := map[string]interface{}{}
		// Not org.Name, which holds what is stored: another request may have renamed the organization.
		if newName != "" && newName != previousName {
			changes["name"] = newName
		}
		if newDescription != "" {
			changes["description"] = newDescription
		}
		if attrs.DeletionRetentionDays != nil {
			changes["deletion-retention-days"] = org.DeletionRetentionDays
		}
		if registryStorageLimit != nil {
			changes["registry-storage-limit"] = org.RegistryStorageLimit
		}
		ev := audit.ResourceEvent("update", "organization", org.ID.String(), org.Name, changes, audit.Scope{OrganizationID: &org.ID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "update organization", err)
		}
	}

	// Return TFE-compatible JSON:API response
	jsonapi.WriteDocument(c, http.StatusOK, h.withCallerPermissions(c, buildTFEOrganizationResponse(org, h.defaultProjectID(org))))
}

// Delete deletes an organization by name
// DELETE /api/v2/organizations/:name
func (h *OrganizationHandlerV2) Delete(c *gin.Context) {
	name := c.Param("name")

	org, err := h.orgRepo.GetByName(name)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Check if user has permission to delete organization
	// Organization deletion requires user to be in "owners" team
	owner, err := h.rbacService.IsOrgOwner(c.Request.Context(), user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}

	if !owner {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to delete this organization. Organization deletion requires membership in the 'owners' team.")
		return
	}

	// The name and identity are captured before the delete; the event is recorded only when this
	// request's delete removed the organization, so one that lost a race records nothing.
	orgID, orgName := org.ID, org.Name
	removed, err := h.orgRepo.WithContext(c.Request.Context()).Tombstone(orgID, user.ID)
	if err != nil {
		if apierror.TombstoneConflict(c, err) {
			return
		}
		apierror.Internal(c, "There was a problem deleting the organization.", err)
		return
	}
	if !removed {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}
	if h.recorder != nil {
		ev := audit.ResourceEvent("delete", "organization", orgID.String(), orgName, nil, audit.Scope{OrganizationID: &orgID}, audit.RequestMeta(c))
		if err := h.recorder.Record(c.Request.Context(), ev); err != nil {
			audit.ReportWriteFailure(c.Request.Context(), "delete organization", err)
		}
	}

	c.Status(http.StatusNoContent)
}

// GetEntitlementSet returns the entitlement set for an organization
// GET /api/v2/organizations/:name/entitlement-set
// TFE-compatible endpoint - returns organization entitlements/features
func (h *OrganizationHandlerV2) GetEntitlementSet(c *gin.Context) {
	org, ok := memberOrganization(c, h.orgRepo, h.authService, h.rbacService)
	if !ok {
		return
	}

	// TFE-compatible entitlement set response
	// This endpoint returns what features/entitlements the organization has access to
	// JSON:API format: id and type at top level, attributes contain the actual data
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[EntitlementSetAttributes]{
		ID:   org.ID.String(),
		Type: "entitlement-sets",
		Attributes: EntitlementSetAttributes{
			CostEstimation:        true,
			ConfigurationDesign:   true,
			Operations:            true,
			PrivateModuleRegistry: true,
			StateStorage:          true,
			Teams:                 true,
			VCSIntegrations:       true,
			UsageReporting:        true,
			AuditLogging:          true,
		},
	})
}

// EntitlementSetAttributes is the TFE entitlement-sets block: which features the deployment
// grants. Constants, because Stackweaver has no billing tiers - everything implemented is on,
// everything without a subsystem (sso, sentinel, agents billing, policy enforcement) reports
// false, and UserLimit 0 means unlimited.
type EntitlementSetAttributes struct {
	CostEstimation        bool `json:"cost-estimation"`
	ConfigurationDesign   bool `json:"configuration-design"`
	Operations            bool `json:"operations"`
	PrivateModuleRegistry bool `json:"private-module-registry"`
	StateStorage          bool `json:"state-storage"`
	Teams                 bool `json:"teams"`
	VCSIntegrations       bool `json:"vcs-integrations"`
	UsageReporting        bool `json:"usage-reporting"`
	UserLimit             int  `json:"user-limit"`
	SelfServeBilling      bool `json:"self-serve-billing"`
	AuditLogging          bool `json:"audit-logging"`
	SSO                   bool `json:"sso"`
	Sentinel              bool `json:"sentinel"`
	Agents                bool `json:"agents"`
	PolicyEnforcement     bool `json:"policy-enforcement"`
}

// createDefaultProject creates the default project and grants the owners team full access
func (h *OrganizationHandlerV2) createDefaultProject(orgID, ownersTeamID uuid.UUID) error {
	// Check if default project already exists
	existing, err := h.projectRepo.GetByOrganizationAndName(orgID, "default")
	if err == nil && existing != nil {
		// Project exists - ensure owners team has access
		_, err := h.teamRepo.GetProjectAccessByTeamAndProject(ownersTeamID, existing.ID)
		if err != nil {
			access := "admin"
			accessEntry := &models.TeamProjectAccess{
				TeamID:    ownersTeamID,
				ProjectID: existing.ID,
				Access:    &access,
			}
			if err := h.teamRepo.CreateProjectAccess(accessEntry); err != nil {
				return fmt.Errorf("failed to grant owners team access to default project: %w", err)
			}
		}
		return nil
	}

	// Create default project
	project := &models.Project{
		OrganizationID: orgID,
		Name:           "default",
		Description:    "Default project for your organization",
	}
	if err := h.projectRepo.Create(project); err != nil {
		return fmt.Errorf("failed to create default project: %w", err)
	}

	// Grant owners team full access to the default project
	access := "admin"
	accessEntry := &models.TeamProjectAccess{
		TeamID:    ownersTeamID,
		ProjectID: project.ID,
		Access:    &access,
	}
	if err := h.teamRepo.CreateProjectAccess(accessEntry); err != nil {
		return fmt.Errorf("failed to grant owners team access to default project: %w", err)
	}

	return nil
}

// cleanupFailedOrgBootstrap removes a partially-bootstrapped organization when a step after the org
// row was created fails (AUD-023). Without this the org create left a half-built organization behind
// (org row + maybe teams/membership, no default project) and returned a 500 - the operation was not
// atomic. It also frees the reserved name (AUD-109) so the caller can retry with the same name.
// Best-effort: it runs in its own transaction and only logs on failure, since the caller is already
// returning an error to the client.
func (h *OrganizationHandlerV2) cleanupFailedOrgBootstrap(orgID uuid.UUID) {
	if err := h.orgRepo.UndoCreate(orgID); err != nil {
		logger.Errorf("Failed to clean up partially-created organization %s after a bootstrap error: %v", orgID, err)
	}
}

// createDefaultTeams creates the default "owners" and "viewers" teams for a new organization
// This function is idempotent - it will skip creating teams that already exist
func (h *OrganizationHandlerV2) createDefaultTeams(orgID uuid.UUID) error {
	// Check if "owners" team already exists
	ownersTeam, err := h.teamRepo.GetByName(orgID, "owners")
	if err != nil {
		if err != gorm.ErrRecordNotFound {
			return fmt.Errorf("failed to check for existing owners team: %w", err)
		}
		// Team doesn't exist, create it
		ownersTeam = &models.Team{
			OrganizationID:             orgID,
			Name:                       "owners",
			Description:                "Organization owners with full control",
			Visibility:                 "secret", // Only visible to owners and org creator
			AllowMemberTokenManagement: true,     // Stored as set: the model carries no column default
		}

		if err := h.teamRepo.Create(ownersTeam); err != nil {
			return fmt.Errorf("failed to create owners team: %w", err)
		}
	}

	// Check if organization access exists for owners team, create if not
	ownersOrgAccess, err := h.teamRepo.GetOrganizationAccess(ownersTeam.ID)
	if err != nil {
		if err != gorm.ErrRecordNotFound {
			return fmt.Errorf("failed to check for existing owners team organization access: %w", err)
		}
		// Organization access doesn't exist, create it
		ownersOrgAccess = &models.TeamOrganizationAccess{
			TeamID:                   ownersTeam.ID,
			ManagePolicies:           true,
			ManagePolicyOverrides:    true,
			ManageWorkspaces:         true,
			ManageVCSSettings:        true,
			ManageProviders:          true,
			ManageModules:            true,
			ManageRunTasks:           true,
			ManageProjects:           true,
			ReadWorkspaces:           true,
			ReadProjects:             true,
			ManageMembership:         true,
			ManageTeams:              true,
			ManageOrganizationAccess: true,
			AccessSecretTeams:        true,
			ManageAgentPools:         true,
		}
		if err := h.teamRepo.CreateOrganizationAccess(ownersOrgAccess); err != nil {
			return fmt.Errorf("failed to create owners team organization access: %w", err)
		}
	} else {
		// Update existing access to ensure all permissions are enabled (in case it was created with defaults)
		loaded := *ownersOrgAccess
		ownersOrgAccess.ManagePolicies = true
		ownersOrgAccess.ManagePolicyOverrides = true
		ownersOrgAccess.ManageWorkspaces = true
		ownersOrgAccess.ManageVCSSettings = true
		ownersOrgAccess.ManageProviders = true
		ownersOrgAccess.ManageModules = true
		ownersOrgAccess.ManageRunTasks = true
		ownersOrgAccess.ManageProjects = true
		ownersOrgAccess.ReadWorkspaces = true
		ownersOrgAccess.ReadProjects = true
		ownersOrgAccess.ManageMembership = true
		ownersOrgAccess.ManageTeams = true
		ownersOrgAccess.ManageOrganizationAccess = true
		ownersOrgAccess.AccessSecretTeams = true
		ownersOrgAccess.ManageAgentPools = true
		if err := h.teamRepo.UpdateOrganizationAccess(&loaded, ownersOrgAccess); err != nil {
			return fmt.Errorf("failed to update owners team organization access: %w", err)
		}
	}

	// Check if "viewers" team already exists
	viewersTeam, err := h.teamRepo.GetByName(orgID, "viewers")
	if err != nil {
		if err != gorm.ErrRecordNotFound {
			return fmt.Errorf("failed to check for existing viewers team: %w", err)
		}
		// Team doesn't exist, create it
		viewersTeam = &models.Team{
			OrganizationID:             orgID,
			Name:                       "viewers",
			Description:                "Organization viewers with read-only access",
			Visibility:                 "organization", // Visible to everyone
			AllowMemberTokenManagement: false,          // Viewers don't need token management
		}

		if err := h.teamRepo.Create(viewersTeam); err != nil {
			return fmt.Errorf("failed to create viewers team: %w", err)
		}
	}

	// Check if organization access exists for viewers team, create if not
	viewersOrgAccess, err := h.teamRepo.GetOrganizationAccess(viewersTeam.ID)
	if err != nil {
		if err != gorm.ErrRecordNotFound {
			return fmt.Errorf("failed to check for existing viewers team organization access: %w", err)
		}
		// Organization access doesn't exist, create it
		viewersOrgAccess = &models.TeamOrganizationAccess{
			TeamID:                   viewersTeam.ID,
			ManagePolicies:           false,
			ManagePolicyOverrides:    false,
			ManageWorkspaces:         false,
			ManageVCSSettings:        false,
			ManageProviders:          false,
			ManageModules:            false,
			ManageRunTasks:           false,
			ManageProjects:           false,
			ReadWorkspaces:           true, // Can view workspaces
			ReadProjects:             true, // Can view projects
			ManageMembership:         false,
			ManageTeams:              false,
			ManageOrganizationAccess: false,
			AccessSecretTeams:        false,
			ManageAgentPools:         false,
		}
		if err := h.teamRepo.CreateOrganizationAccess(viewersOrgAccess); err != nil {
			return fmt.Errorf("failed to create viewers team organization access: %w", err)
		}
	} else {
		// Update existing access to ensure correct read-only permissions
		loaded := *viewersOrgAccess
		viewersOrgAccess.ManagePolicies = false
		viewersOrgAccess.ManagePolicyOverrides = false
		viewersOrgAccess.ManageWorkspaces = false
		viewersOrgAccess.ManageVCSSettings = false
		viewersOrgAccess.ManageProviders = false
		viewersOrgAccess.ManageModules = false
		viewersOrgAccess.ManageRunTasks = false
		viewersOrgAccess.ManageProjects = false
		viewersOrgAccess.ReadWorkspaces = true
		viewersOrgAccess.ReadProjects = true
		viewersOrgAccess.ManageMembership = false
		viewersOrgAccess.ManageTeams = false
		viewersOrgAccess.ManageOrganizationAccess = false
		viewersOrgAccess.AccessSecretTeams = false
		viewersOrgAccess.ManageAgentPools = false
		if err := h.teamRepo.UpdateOrganizationAccess(&loaded, viewersOrgAccess); err != nil {
			return fmt.Errorf("failed to update viewers team organization access: %w", err)
		}
	}

	return nil
}

// GetEffectivePermissions returns the authenticated user's effective permissions for an organization.
// This is the union of all permissions from all teams the user is a member of.
// Used by the frontend to conditionally show/hide UI elements based on permissions.
func (h *OrganizationHandlerV2) GetEffectivePermissions(c *gin.Context) {
	orgName := c.Param("name")
	userID, exists := c.Get("user_id")
	if !exists {
		jsonapi.WriteErrorNoDetail(c, http.StatusUnauthorized, "Unauthorized")
		return
	}

	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusNotFound, "Organization not found")
		return
	}

	perms, err := h.rbacService.GetEffectivePermissions(c.Request.Context(), userID.(uuid.UUID), org.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusForbidden, "Access denied")
		return
	}

	// Convert Permission keys to strings for JSON
	result := make(map[string]bool)
	for perm, granted := range perms {
		result[string(perm)] = granted
	}
	// Always present, so a client can tell "not an owner" from an API that does not report it.
	result[string(rbac.PermissionOrgAdmin)] = perms[rbac.PermissionOrgAdmin]

	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[map[string]bool]{
		ID:         org.ID.String(),
		Type:       "effective-permissions",
		Attributes: result,
	})
}

// withCallerPermissions sets the per-caller members of the permissions block on a single
// organization's response. A failed check leaves them false, which hides the feature.
func (h *OrganizationHandlerV2) withCallerPermissions(c *gin.Context, res jsonapi.Resource[OrganizationResponseAttributes]) jsonapi.Resource[OrganizationResponseAttributes] {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil || h.rbacService == nil {
		return res
	}
	orgID, err := uuid.Parse(res.Attributes.ExternalID)
	if err != nil {
		return res
	}
	if ok, err := h.rbacService.CheckOrgManageVCSSettings(c.Request.Context(), user.ID, orgID); err == nil {
		res.Attributes.Permissions.CanManageGitCredentials = ok
	}
	return res
}
