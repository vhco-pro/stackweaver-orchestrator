// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/levelrefs"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	vcs "github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// PlaybookHandler handles Ansible playbook API endpoints
type PlaybookHandler struct {
	playbookRepo *repository.AnsiblePlaybookRepository
	templateRepo *repository.AnsibleJobTemplateRepository
	jobRepo      *repository.AnsibleJobRepository
	scheduleRepo *repository.AnsibleScheduleRepository
	projectRepo  *repository.ProjectRepository
	orgRepo      *repository.OrganizationRepository
	authService  *auth.Service
	rbacService  *rbac.Service
	// workItems creates the playbook's snapshot syncs as work items (#933, D2).
	workItems         *ansible.WorkItemService
	vcsRegistry       *vcs.ProviderRegistry
	vcsConnectionRepo *repository.VCSConnectionRepository
	levelRefs         *levelrefs.Checker
	// credentialRepo backs the template multi-credential endpoints (wired via
	// SetCredentialRepo).
	credentialRepo *repository.AnsibleCredentialRepository
	// agentPoolRepo backs the agent pool org-ownership check on template
	// create/update (wired via SetAgentPoolRepo).
	agentPoolRepo *repository.AgentPoolRepository
	// jobService owns the rule about what a job template may name
	// (JobService.CheckTemplateReferents): it is what later launches the template.
	jobService *ansible.JobService
	// providers resolves a connection's VCS provider for the playbook file listing. It is the
	// registry in production; a test serves a fixed listing through it.
	providers providerSource
	// snapshots is the object storage the published playbook snapshots are read from.
	snapshots storage.Client
}

// providerSource is the one method of vcs.ProviderRegistry the playbook file listing calls,
// declared where it is used so a test can stand in for the provider.
type providerSource interface {
	GetProvider(conn *models.VCSConnection) (vcs.ProviderService, error)
}

// NewPlaybookHandler creates a new playbook handler
func NewPlaybookHandler(
	playbookRepo *repository.AnsiblePlaybookRepository,
	templateRepo *repository.AnsibleJobTemplateRepository,
	jobRepo *repository.AnsibleJobRepository,
	scheduleRepo *repository.AnsibleScheduleRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	workItems *ansible.WorkItemService,
	vcsRegistry *vcs.ProviderRegistry,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	jobService *ansible.JobService,
) *PlaybookHandler {
	h := &PlaybookHandler{
		jobService:        jobService,
		playbookRepo:      playbookRepo,
		templateRepo:      templateRepo,
		jobRepo:           jobRepo,
		scheduleRepo:      scheduleRepo,
		projectRepo:       projectRepo,
		orgRepo:           orgRepo,
		authService:       authService,
		rbacService:       rbacService,
		workItems:         workItems,
		vcsRegistry:       vcsRegistry,
		vcsConnectionRepo: vcsConnectionRepo,
	}
	if vcsRegistry != nil {
		h.providers = vcsRegistry
	}
	return h
}

// SetAgentPoolRepo wires the agent pool repository used to verify pool
// ownership on template create/update.
func (h *PlaybookHandler) SetAgentPoolRepo(repo *repository.AgentPoolRepository) {
	h.agentPoolRepo = repo
}

// validateAgentPoolInOrg verifies the referenced agent pool belongs to orgID -
// a template carrying another org's pool would route every launch (manual,
// scheduled, webhook, workflow) onto that org's self-hosted runners - and that it
// lets the template's project use it, which every launch checks again (#1376).
// Writes a 400 response and returns false when the pool is missing, foreign or not
// usable by the project.
func (h *PlaybookHandler) validateAgentPoolInOrg(c *gin.Context, poolID, orgID, projectID uuid.UUID) bool {
	if h.agentPoolRepo == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Agent pool validation unavailable")
		return false
	}
	pool, err := h.agentPoolRepo.GetCustomerByID(poolID, true)
	if err != nil || pool.OrganizationID != orgID {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Agent pool not found in this organization")
		return false
	}
	if !pool.AllowsInventory(&projectID) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request",
			fmt.Sprintf("agent pool %q does not let the template's project use it; choose a pool the project may use, or add the project to the pool's allowed projects", pool.Name))
		return false
	}
	return true
}

// refuseTemplateSchedule answers a write that asks a job template for a schedule of its own, and reports
// whether it did. Nothing reads one: what starts a template on a schedule is a schedule resource. A nil
// value, false and the empty cron ask for nothing, and clear what an earlier release stored.
func refuseTemplateSchedule(c *gin.Context, enabled *bool, cron *string) bool {
	attribute := ""
	switch {
	case enabled != nil && *enabled:
		attribute = "schedule-enabled"
	case cron != nil && *cron != "":
		attribute = "schedule-cron"
	default:
		return false
	}
	jsonapi.WriteAttributeError(c, "Unprocessable Entity", attribute, "a job template has no schedule of its own; "+
		"create a schedule that launches it with POST /api/v2/organizations/:name/ansible/schedules")
	return true
}

// templateJobType reads a template's job-type attribute: run or check, run when empty (#1376). It
// writes a 422 naming the attribute and returns false for any other value.
func templateJobType(c *gin.Context, sent string) (models.AnsibleJobType, bool) {
	switch models.AnsibleJobType(sent) {
	case "", models.AnsibleJobTypeRun:
		return models.AnsibleJobTypeRun, true
	case models.AnsibleJobTypeCheck:
		return models.AnsibleJobTypeCheck, true
	case models.AnsibleJobTypeSyntax, models.AnsibleJobTypeAdHoc:
		// A job of a template is a run or a check, as AWX's job templates; syntax checks and ad hoc
		// commands are launched directly.
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
		fmt.Sprintf("job-type %q is not a job template's job type; use run or check", sent))
	return "", false
}

// normalizeSourceMode validates the requested playbook source mode, defaulting to
// "cached" for empty or unrecognized values.
func normalizeSourceMode(mode string) string {
	if mode == models.PlaybookSourceModeFresh {
		return models.PlaybookSourceModeFresh
	}
	return models.PlaybookSourceModeCached
}

// normalizeJobSliceCount clamps the slice count to [1, 50] - AWX warns that
// very high node counts degrade the scheduler.
func normalizeJobSliceCount(n int) int {
	if n < 1 {
		return 1
	}
	if n > 50 {
		return 50
	}
	return n
}

// generateHostConfigKey returns a random 32-hex-char provisioning callback key.
func generateHostConfigKey() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// maybeRegisterADOWebhook registers Azure DevOps service hook subscriptions for a specific repo
// in a background goroutine (vcs.RegisterRepoWebhooksInBackground). A registration it cannot make,
// such as one without STACKWEAVER_WEBHOOK_BASE_URL, is logged as a warning.
//
// It takes the connection, not its identifier: the registration is made with the connection's
// token, so the caller hands over a connection it has already held to the playbook's
// organization (vcsConnectionAccepted, storedVCSConnection, resolveDiscoveryContext).
func (h *PlaybookHandler) maybeRegisterADOWebhook(conn *models.VCSConnection, repoPath string) {
	vcs.RegisterRepoWebhooksInBackground(h.vcsRegistry, conn, repoPath, "playbook")
}

// vcsConnectionAccepted loads the VCS connection a playbook of the project is about to name, and
// answers the request when the playbook may not name it. It reports whether the handler may go
// on to store the identifier.
//
// The rule is ansible.PlaybookVCSConnection, the one every later use of the stored identifier
// applies again. A connection of another organization gets the same 400 as one that does not
// exist.
func (h *PlaybookHandler) vcsConnectionAccepted(c *gin.Context, projectID, connectionID uuid.UUID) (*models.VCSConnection, bool) {
	if h.vcsConnectionRepo == nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "VCS connection validation unavailable")
		return nil, false
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
	conn, err := ansible.PlaybookVCSConnection(scope, projectID, connectionID)
	if !referentsAccepted(c, err, "Failed to check the VCS connection") {
		return nil, false
	}
	return conn, true
}

// storedVCSConnection loads the connection a stored playbook names, for a use that follows a
// write which did not change it. It is nil when the playbook names none or names one outside its
// organization, which a row stored before the write path checked may.
func (h *PlaybookHandler) storedVCSConnection(ctx context.Context, playbook *models.AnsiblePlaybook) *models.VCSConnection {
	if playbook.VCSConnectionID == nil || h.vcsConnectionRepo == nil {
		return nil
	}
	scope := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx)
	conn, err := ansible.PlaybookVCSConnection(scope, playbook.ProjectID, *playbook.VCSConnectionID)
	if err != nil {
		return nil
	}
	return conn
}

// cacheTimeoutMember is the cache timeout of a write. A number that is no 64-bit integer does not end the
// decode, so it is refused as any other number out of range.
type cacheTimeoutMember struct {
	jsonapi.Nullable[int64]
	refused bool
}

func (m *cacheTimeoutMember) UnmarshalJSON(data []byte) error {
	err := m.Nullable.UnmarshalJSON(data)
	var mismatch *json.UnmarshalTypeError
	m.refused = errors.As(err, &mismatch) && strings.HasPrefix(mismatch.Value, "number")
	if m.refused {
		return nil
	}
	return err
}

// sent reports whether the write has a timeout; null counts as absent.
func (m *cacheTimeoutMember) sent() bool { return m.Present && !m.Null }

// playbookCacheTimeout is the cache timeout a create or update sends, 0 when it sends none. It writes the
// error and returns false when the value is out of range.
func playbookCacheTimeout(c *gin.Context, timeout cacheTimeoutMember) (int, bool) {
	if !timeout.sent() {
		return 0, true
	}
	if timeout.refused || timeout.Value < 0 || timeout.Value > maxUpdateCacheTimeout {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "update-cache-timeout",
			fmt.Sprintf("update-cache-timeout must be between 0 and %d seconds", maxUpdateCacheTimeout))
		return 0, false
	}
	return int(timeout.Value), true
}

// CreatePlaybookRequest represents the request to create a playbook
type CreatePlaybookRequest struct {
	Data *struct {
		Type       string `json:"type" doc:"Send ansible-playbooks. A missing or different type returns 400."`
		Attributes struct {
			Name            string  `json:"name" doc:"Required. A blank name returns 422. A duplicate name in the project returns 409."`
			Description     string  `json:"description"`
			VCSRepositoryID *string `json:"vcs-repository-id,omitempty"`
			VCSRepository   string  `json:"vcs-repository" doc:"Repository full name, for example owner/repo. Supply both the repository and a vcs-connection relationship, or omit both. Supplying only one returns 422."`
			VCSBranch       string  `json:"vcs-branch"`    // Branch to use (empty: the repository's default branch)
			PlaybookPath    string  `json:"playbook-path"` // Path to playbook file in repo
			SourceMode      string  `json:"source-mode"`   // "cached" (default) or "fresh"
			// UpdateCacheTimeout is in seconds.
			UpdateCacheTimeout cacheTimeoutMember `json:"update-cache-timeout" doc:"How old, in seconds, the playbook's snapshot may be for a launch in fresh mode to run it instead of updating from Git first: 0 to 2147483647, and 422 outside that range. 0 updates for every launch. The snapshot is run again only when it is of the playbook's current source and the last sync succeeded, and never by a launch that sends source-mode fresh itself. Cached mode does not use it. Absent or null means 0."`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"`
			VCSConnection struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"vcs-connection,omitempty"`
		} `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *CreatePlaybookRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdatePlaybookRequest represents the request to update a playbook
type UpdatePlaybookRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name            *string                 `json:"name,omitempty"`
			Description     *string                 `json:"description,omitempty"`
			VCSRepositoryID jsonapi.NotNull[string] `json:"vcs-repository-id,omitempty"`
			VCSRepository   *string                 `json:"vcs-repository,omitempty"`
			VCSBranch       *string                 `json:"vcs-branch,omitempty"`
			PlaybookPath    *string                 `json:"playbook-path,omitempty"`
			SourceMode      *string                 `json:"source-mode,omitempty"`
			// UpdateCacheTimeout is in seconds.
			UpdateCacheTimeout cacheTimeoutMember `json:"update-cache-timeout" doc:"How old, in seconds, the playbook's snapshot may be for a launch in fresh mode to run it instead of updating from Git first: 0 to 2147483647, and 422 outside that range. 0 updates for every launch. The snapshot is run again only when it is of the playbook's current source and the last sync succeeded, and never by a launch that sends source-mode fresh itself. Cached mode does not use it. Absent or null leaves the stored value."`
		} `json:"attributes"`
		Relationships struct {
			VCSConnection jsonapi.RelationshipUpdate `json:"vcs-connection,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// CreateJobTemplateRequest represents the request to create a job template
type CreateJobTemplateRequest struct {
	Data *struct {
		Type       string `json:"type" doc:"Send ansible-job-templates. A missing or different type returns 400."`
		Attributes struct {
			Name          string                `json:"name" doc:"Required. A blank name returns 422. A duplicate name in the project returns 409."`
			Description   string                `json:"description"`
			ExtraVars     models.ExtraVariables `json:"extra-vars"`
			Limit         string                `json:"limit"`
			Tags          string                `json:"tags"`
			SkipTags      string                `json:"skip-tags"`
			Verbosity     int                   `json:"verbosity"`
			Forks         *int                  `json:"forks" doc:"Parallelism for jobs launched from this template. 0, omission or null leaves forks unset so the executor omits -f and the applicable ansible.cfg or Ansible's default of 5 applies. A positive integer passes -f <n>. A negative value answers 422 with a source.pointer to /data/attributes/forks."`
			BecomeEnabled bool                  `json:"become-enabled"`
			DiffMode      bool                  `json:"diff-mode"`
			// JobType is run or check, run when empty; the two flags default to off (#1376).
			JobType             string `json:"job-type"`
			AskJobTypeOnLaunch  bool   `json:"ask-job-type-on-launch"`
			AskDiffModeOnLaunch bool   `json:"ask-diff-mode-on-launch"`
			// The four flags that let a launch set its own value, off when not sent (#1118).
			AskVariablesOnLaunch bool `json:"ask-variables-on-launch"`
			AskLimitOnLaunch     bool `json:"ask-limit-on-launch"`
			AskTagsOnLaunch      bool `json:"ask-tags-on-launch"`
			AskSkipTagsOnLaunch  bool `json:"ask-skip-tags-on-launch"`
			// AskSourceModeOnLaunch lets a launch set the playbook source mode of its job (#725).
			AskSourceModeOnLaunch bool   `json:"ask-source-mode-on-launch"`
			ScheduleEnabled       bool   `json:"schedule-enabled" doc:"Always false: a job template has no schedule of its own, and true answers 422. Create a schedule for the template under /ansible/schedules instead."`
			ScheduleCron          string `json:"schedule-cron" doc:"Always empty: a job template has no schedule of its own, and any other value answers 422. Create a schedule for the template under /ansible/schedules instead."`
			// Lifecycle controls; Enabled is a pointer so an omitted field keeps
			// the default (enabled) without a zero-value footgun.
			Enabled           *bool `json:"enabled"`
			TimeoutSeconds    int   `json:"timeout-seconds"`
			AllowSimultaneous bool  `json:"allow-simultaneous"`
			RetentionDays     *int  `json:"retention-days"`
			JobSliceCount     int   `json:"job-slice-count"`
			// The template's run image and identity binding (#933, D6, D8); empty inherits.
			RunImageID        *string `json:"run-image-id"`
			IdentityBindingID *string `json:"identity-binding-id"`
			// Launch the template when a commit changes its VCS inventory (#1398).
			LaunchOnInventoryChange bool `json:"launch-on-inventory-change"`
		} `json:"attributes"`
		Relationships struct {
			Project struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"`
			Playbook struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"playbook"`
			Inventory struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"inventory"`
			// Credentials is the template's credential set (AWX-style: at most one
			// per type, vault credentials may repeat with distinct vault IDs).
			// Omitting it on update leaves the set untouched; sending an empty
			// array clears it.
			Credentials struct {
				Data []struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"credentials,omitempty"`
			AgentPool struct {
				Data *struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"agent-pool,omitempty"`
		} `json:"relationships"`
	} `json:"data" binding:"required" doc:"Required. Omitting data or sending null returns 400."`
}

func (r *CreateJobTemplateRequest) PrimaryType() (string, bool) {
	if r.Data == nil {
		return "", false
	}
	return r.Data.Type, true
}

// UpdateJobTemplateRequest represents the request to update a job template
type UpdateJobTemplateRequest struct {
	Data struct {
		ID         string `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string `json:"type"`
		Attributes struct {
			Name          *string                `json:"name,omitempty"`
			Description   *string                `json:"description,omitempty"`
			ExtraVars     *models.ExtraVariables `json:"extra-vars,omitempty"`
			Limit         *string                `json:"limit,omitempty"`
			Tags          *string                `json:"tags,omitempty"`
			SkipTags      *string                `json:"skip-tags,omitempty"`
			Verbosity     *int                   `json:"verbosity,omitempty"`
			Forks         *int                   `json:"forks,omitempty" doc:"Parallelism for jobs launched from this template. 0 clears the override so the executor omits -f and the applicable ansible.cfg or Ansible's default of 5 applies. Omitting forks or sending null keeps the stored value. A positive integer sets the override. A negative value answers 422 with a source.pointer to /data/attributes/forks."`
			BecomeEnabled *bool                  `json:"become-enabled,omitempty"`
			DiffMode      *bool                  `json:"diff-mode,omitempty"`
			// JobType and the two ask-on-launch flags (#1376).
			JobType               *string                  `json:"job-type,omitempty"`
			AskJobTypeOnLaunch    *bool                    `json:"ask-job-type-on-launch,omitempty"`
			AskDiffModeOnLaunch   *bool                    `json:"ask-diff-mode-on-launch,omitempty"`
			AskVariablesOnLaunch  *bool                    `json:"ask-variables-on-launch,omitempty"`
			AskLimitOnLaunch      *bool                    `json:"ask-limit-on-launch,omitempty"`
			AskTagsOnLaunch       *bool                    `json:"ask-tags-on-launch,omitempty"`
			AskSkipTagsOnLaunch   *bool                    `json:"ask-skip-tags-on-launch,omitempty"`
			AskSourceModeOnLaunch *bool                    `json:"ask-source-mode-on-launch,omitempty"`
			ScheduleEnabled       *bool                    `json:"schedule-enabled,omitempty" doc:"Always false: a job template has no schedule of its own, and true answers 422. Create a schedule for the template under /ansible/schedules instead."`
			ScheduleCron          *string                  `json:"schedule-cron,omitempty" doc:"Always empty: a job template has no schedule of its own, and any other value answers 422. Create a schedule for the template under /ansible/schedules instead."`
			Enabled               *bool                    `json:"enabled,omitempty"`
			TimeoutSeconds        *int                     `json:"timeout-seconds,omitempty"`
			RunImageID            jsonapi.Nullable[string] `json:"run-image-id,omitempty"`
			IdentityBindingID     jsonapi.Nullable[string] `json:"identity-binding-id,omitempty"`
			AllowSimultaneous     *bool                    `json:"allow-simultaneous,omitempty"`
			// A negative value clears the override (inherit the org setting).
			RetentionDays           *int  `json:"retention-days,omitempty"`
			JobSliceCount           *int  `json:"job-slice-count,omitempty"`
			AllowCallbacks          *bool `json:"allow-callbacks,omitempty"`
			LaunchOnWebhook         *bool `json:"launch-on-webhook,omitempty"`
			LaunchOnInventoryChange *bool `json:"launch-on-inventory-change,omitempty"`
		} `json:"attributes"`
		Relationships struct {
			Playbook  jsonapi.FixedRelationshipUpdate `json:"playbook,omitempty"`
			Inventory jsonapi.FixedRelationshipUpdate `json:"inventory,omitempty"`
			// Credentials is the template's credential set (AWX-style: at most one
			// per type, vault credentials may repeat with distinct vault IDs).
			// Omitting it on update leaves the set untouched; sending an empty
			// array clears it.
			Credentials struct {
				Data jsonapi.NotNull[[]jsonapi.ResourceID] `json:"data"`
			} `json:"credentials,omitempty"`
			AgentPool jsonapi.RelationshipUpdate `json:"agent-pool,omitempty"`
		} `json:"relationships,omitempty"`
	} `json:"data"`
}

// ListPlaybooks lists all playbooks for a project
// GET /api/v2/projects/:id/ansible/playbooks
func (h *PlaybookHandler) ListPlaybooks(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return
	}

	// RBAC: check project-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		"",
		rbac.PermissionAnsiblePlaybookRead,
		&projectID,
	)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, projectID, "You do not have permission to list playbooks in this project", "Project not found")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	playbooks, total, err := h.playbookRepo.ListByProject(projectID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list playbooks")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.playbooksResponse(c.Request.Context(), playbooks), jsonapi.NewPaginationMeta(page, perPage, total))
}

// ListPlaybooksByOrganization lists all playbooks for an organization
// GET /api/v2/organizations/:name/ansible/playbooks
func (h *PlaybookHandler) ListPlaybooksByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list playbooks in this organization")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	playbooks, total, err := h.playbookRepo.ListByOrganization(org.ID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list playbooks")
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, h.playbooksResponse(c.Request.Context(), playbooks), jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetPlaybook retrieves a playbook by ID
// GET /api/v2/ansible/playbooks/:id
func (h *PlaybookHandler) GetPlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookRead,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, playbook.ProjectID, "You do not have permission to view this playbook", "Playbook not found")
		return
	}

	ctx := c.Request.Context()
	res := h.playbookResponse(ctx, playbook)
	if playbook.LastSyncStatus == "syncing" {
		item, err := h.playbookRepo.ActiveSync(ctx, playbook)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Could not read playbook sync placement")
			return
		}
		if item != nil && item.PlaybookSnapshotSource == playbook.SnapshotSource() {
			res.Attributes.SyncImagePull = placement.WorkItemImagePull(item)
		}
	}
	jsonapi.WriteDocument(c, http.StatusOK, res)
}

// CreatePlaybookByOrganization creates a new playbook (org-scoped, TFE-compatible pattern)
// POST /api/v2/organizations/:name/ansible/playbooks
func (h *PlaybookHandler) CreatePlaybookByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create playbooks in this organization")
		return
	}

	var req CreatePlaybookRequest
	if !jsonapi.BindDocument(c, &req, playbooksType) {
		return
	}
	if strings.TrimSpace(req.Data.Attributes.Name) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name is required")
		return
	}
	if utf8.RuneCountInString(req.Data.Attributes.Name) > maxPlaybookName {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", errPlaybookNameTooLong.Error())
		return
	}
	if refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{Attribute: "vcs-repository", Value: &req.Data.Attributes.VCSRepository},
		ansible.SentValue{Attribute: "vcs-branch", Value: &req.Data.Attributes.VCSBranch},
		ansible.SentValue{Attribute: "playbook-path", Value: &req.Data.Attributes.PlaybookPath})); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	connection := req.Data.Relationships.VCSConnection.Data
	repo := req.Data.Attributes.VCSRepository
	if connection == nil && repo != "" || connection != nil && strings.TrimSpace(repo) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "vcs-repository", "Supply a repository and its VCS connection together, or omit both")
		return
	}

	var requestedProjectID string
	if project := req.Data.Relationships.Project.Data; project != nil {
		requestedProjectID = project.ID
	}
	projectID, ok := h.resolveProjectForOrg(c, org, requestedProjectID)
	if !ok {
		return
	}

	playbookPath := req.Data.Attributes.PlaybookPath
	if playbookPath == "" {
		playbookPath = "site.yml"
	}
	if _, err := normalizePlaybookPath(playbookPath); err != nil {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "playbook-path", err.Error())
		return
	}
	cacheTimeout, ok := playbookCacheTimeout(c, req.Data.Attributes.UpdateCacheTimeout)
	if !ok {
		return
	}

	playbook := &models.AnsiblePlaybook{
		ProjectID:     projectID,
		Name:          req.Data.Attributes.Name,
		Description:   req.Data.Attributes.Description,
		VCSRepository: req.Data.Attributes.VCSRepository,
		VCSBranch:     req.Data.Attributes.VCSBranch,
		PlaybookPath:  playbookPath,
		SourceMode:    normalizeSourceMode(req.Data.Attributes.SourceMode),

		UpdateCacheTimeout: cacheTimeout,
	}

	// A repository source uses a connection from the playbook's organization to clone.
	var vcsConn *models.VCSConnection
	if connection != nil {
		vid, err := uuid.Parse(connection.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
			return
		}
		conn, ok := h.vcsConnectionAccepted(c, projectID, vid)
		if !ok {
			return
		}
		vcsConn = conn
		playbook.VCSConnectionID = &vid
	}

	if !validateGitSource(c, vcsConn, playbook.VCSRepository, playbook.VCSBranch) {
		return
	}
	// Without a branch the playbook follows its repository's default branch, read once here and
	// stored by name (#1608). A playbook without a repository has no branch to resolve.
	binding, ok := vcsbinding.Resolve(c, h.providers, vcsConn, playbook.VCSRepository, req.Data.Attributes.VCSRepositoryID)
	if !ok {
		return
	}
	playbook.VCSRepositoryID, playbook.VCSRepositoryCurrent = binding.ID, binding.CurrentName
	if playbook.VCSBranch == "" && playbook.VCSRepository != "" {
		branch, _, ok := defaultBranchForWrite(c, h.providers, vcsConn, playbook.VCSRepository, nil)
		if !ok {
			return
		}
		playbook.VCSBranch = branch
	}

	if err := h.playbookRepo.CreateWithVCSConnection(c.Request.Context(), playbook); err != nil {
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
		case repository.IsUniqueViolation(err):
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A playbook with this name already exists in the project")
		default:
			apierror.Internal(c, "Creating the playbook", err)
		}
		return
	}

	// Register ADO webhooks if this playbook is linked to an Azure DevOps repository
	h.maybeRegisterADOWebhook(vcsConn, playbook.VCSRepository)

	// Auto-trigger sync for VCS-backed playbooks
	h.enqueueInitialSync(playbook)

	jsonapi.WriteDocument(c, http.StatusCreated, h.playbookResponse(c.Request.Context(), playbook))
}

// UpdatePlaybook updates a playbook
// PATCH /api/v2/ansible/playbooks/:id
//
// The edit runs under the playbook's row lock (AnsiblePlaybookRepository.UpdateLocked) and writes
// only the columns the request names, so it never rolls back a snapshot the sync machinery
// published or a connection a delete cleared while the request was in flight (#1330, D2).
func (h *PlaybookHandler) UpdatePlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// The project a playbook belongs to never changes, so this read only serves the permission check.
	current, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		current.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&current.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, current.ProjectID, "You do not have permission to update this playbook", "Playbook not found")
		return
	}

	var req UpdatePlaybookRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != playbooksType {
		jsonapi.WriteWrongType(c, playbooksType, req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, current.ID) {
		return
	}
	attrs := req.Data.Attributes
	if attrs.VCSRepositoryID.Null {
		jsonapi.WriteNullRefused(c, "data.attributes.vcs-repository-id", "omit the ID to keep the repository binding")
		return
	}
	if attrs.Name != nil && strings.TrimSpace(*attrs.Name) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name is required")
		return
	}
	if utf8.RuneCountInString(derefString(attrs.Name)) > maxPlaybookName {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", errPlaybookNameTooLong.Error())
		return
	}
	if refused := ansible.RefusedFields(ansible.CheckSourceLocationLengths(
		ansible.SentValue{Attribute: "vcs-repository", Value: attrs.VCSRepository},
		ansible.SentValue{Attribute: "vcs-branch", Value: attrs.VCSBranch},
		ansible.SentValue{Attribute: "playbook-path", Value: attrs.PlaybookPath})); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if attrs.PlaybookPath != nil && *attrs.PlaybookPath != "" {
		if _, err := normalizePlaybookPath(*attrs.PlaybookPath); err != nil {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "playbook-path", err.Error())
			return
		}
	}
	cacheTimeout, ok := playbookCacheTimeout(c, attrs.UpdateCacheTimeout)
	if !ok {
		return
	}
	var newConnectionID *uuid.UUID
	clearConnection := false
	if connection := req.Data.Relationships.VCSConnection.Data; connection.Present {
		if connection.Value.ID == "" { // null or an empty id
			clearConnection = true
		} else {
			vid, err := uuid.Parse(connection.Value.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid VCS connection ID")
				return
			}
			newConnectionID = &vid
		}
	}

	targetName := current.VCSRepository
	if attrs.VCSRepository != nil {
		targetName = *attrs.VCSRepository
	}
	sourceEdit := attrs.VCSRepository != nil || attrs.VCSRepositoryID.Present || newConnectionID != nil || clearConnection
	var binding *vcs.RepositoryBinding
	if !clearConnection && (attrs.VCSRepositoryID.Present || targetName != current.VCSRepository ||
		(newConnectionID != nil && !reflect.DeepEqual(newConnectionID, current.VCSConnectionID))) {
		connectionID := newConnectionID
		if connectionID == nil {
			connectionID = current.VCSConnectionID
		}
		var conn *models.VCSConnection
		if connectionID != nil {
			var ok bool
			conn, ok = h.vcsConnectionAccepted(c, current.ProjectID, *connectionID)
			if !ok {
				return
			}
		}
		var ok bool
		binding, ok = vcsbinding.Resolve(c, h.providers, conn, targetName, attrs.VCSRepositoryID.Pointer())
		if !ok {
			return
		}
	}
	if clearConnection && attrs.VCSRepositoryID.Present {
		jsonapi.WriteAttributeError(c, "Invalid repository settings", "vcs-repository-id", "A repository ID requires a connection.")
		return
	}

	// A repository changed without a branch, or a branch cleared, follows the default branch of
	// the repository the playbook will have (#1608). The provider is asked before the row is
	// locked, so no lock is held over a call to the VCS host.
	readDefaultBranch := targetName != "" && leavesBranchToDefault(current.VCSRepository, attrs.VCSRepository, attrs.VCSBranch)
	if readDefaultBranch {
		var conn *models.VCSConnection
		switch {
		case clearConnection:
		case newConnectionID != nil:
			accepted, ok := h.vcsConnectionAccepted(c, current.ProjectID, *newConnectionID)
			if !ok {
				return
			}
			conn = accepted
		default:
			if current.VCSConnectionID != nil {
				var ok bool
				conn, ok = h.vcsConnectionAccepted(c, current.ProjectID, *current.VCSConnectionID)
				if !ok {
					return
				}
			}
		}
		name := targetName
		var tracked *defaultBranchBinding
		if binding != nil && binding.CurrentName != nil {
			name = *binding.CurrentName
		}
		if !clearConnection && binding == nil && current.VCSRepositoryID != nil {
			tracked = &defaultBranchBinding{
				db: h.vcsConnectionRepo.DB(), resource: &models.AnsiblePlaybook{}, id: current.ID,
				binding: vcs.RepositoryBinding{ID: current.VCSRepositoryID, ConfiguredName: targetName, CurrentName: current.VCSRepositoryCurrent},
			}
		}
		branch, _, ok := defaultBranchForWrite(c, h.providers, conn, name, tracked)
		if !ok {
			return
		}
		attrs.VCSBranch = &branch
	}

	playbook, err := h.playbookRepo.UpdateLocked(c.Request.Context(), id, func(tx *gorm.DB, playbook *models.AnsiblePlaybook) (map[string]any, error) {
		if (sourceEdit || readDefaultBranch) && (playbook.VCSRepository != current.VCSRepository ||
			!reflect.DeepEqual(playbook.VCSConnectionID, current.VCSConnectionID) ||
			((binding != nil || readDefaultBranch) && !reflect.DeepEqual(playbook.VCSRepositoryID, current.VCSRepositoryID))) {
			return nil, repository.ErrEditConflict
		}
		columns := map[string]any{}
		if attrs.Name != nil {
			columns["name"] = *attrs.Name
		}
		if attrs.Description != nil {
			columns["description"] = *attrs.Description
		}
		if attrs.VCSRepository != nil {
			columns["vcs_repository"] = *attrs.VCSRepository
		}
		if clearConnection || binding != nil {
			columns["vcs_repository_id"], columns["vcs_repository_current"], columns["vcs_repository_status"] = nil, nil, nil
			columns["vcs_detached_provider"], columns["vcs_detached_account_id"], columns["vcs_detached_account_name"] = nil, nil, nil
			if binding != nil {
				columns["vcs_repository_id"], columns["vcs_repository_current"] = binding.ID, binding.CurrentName
				if !reflect.DeepEqual(binding.ID, playbook.VCSRepositoryID) {
					// Another repository under the same name has the same source, and the snapshot is not of it.
					columns["published_snapshot_source"] = ""
				}
			}
		}
		if attrs.VCSBranch != nil {
			columns["vcs_branch"] = *attrs.VCSBranch
		}
		if attrs.PlaybookPath != nil {
			columns["playbook_path"] = *attrs.PlaybookPath
		}
		if attrs.SourceMode != nil {
			columns["source_mode"] = normalizeSourceMode(*attrs.SourceMode)
		}
		if attrs.UpdateCacheTimeout.sent() {
			columns["update_cache_timeout"] = cacheTimeout
		}
		bound := h.boundTo(tx)
		var conn *models.VCSConnection
		switch {
		case clearConnection:
			columns["vcs_connection_id"] = nil
		case newConnectionID != nil || (binding != nil || readDefaultBranch) && playbook.VCSConnectionID != nil:
			connectionID := newConnectionID
			if connectionID == nil {
				connectionID = playbook.VCSConnectionID
			}
			if err := repository.LockVCSConnectionForReference(tx, *connectionID); err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "VCS connection not found")
					return nil, errUpdateAnswered
				}
				return nil, err
			}
			var ok bool
			conn, ok = bound.vcsConnectionAccepted(c, playbook.ProjectID, *connectionID)
			if !ok {
				return nil, errUpdateAnswered
			}
			columns["vcs_connection_id"] = *connectionID
		default:
			conn = bound.storedVCSConnection(c.Request.Context(), playbook)
		}
		repo, branch := playbook.VCSRepository, playbook.VCSBranch
		if attrs.VCSRepository != nil {
			repo = *attrs.VCSRepository
		}
		if attrs.VCSBranch != nil {
			branch = *attrs.VCSBranch
		}
		if !validateGitSource(c, conn, repo, branch) {
			return nil, errUpdateAnswered
		}
		if playbookRunsOtherwise(playbook, columns) && !bound.playbookInventoriesAccepted(c, tx, user.ID, playbook.ID) {
			return nil, errUpdateAnswered
		}
		return columns, nil
	})
	switch {
	case errors.Is(err, errUpdateAnswered), apierror.StateMutationConflict(c, err):
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A playbook with this name already exists in the project")
		return
	case err != nil:
		logger.Warnf("Failed to update playbook %s: %v", id, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update playbook")
		return
	}

	// Register ADO webhooks if this playbook is linked to an Azure DevOps repository. The
	// connection is loaded again within the playbook's organization: an update that does not
	// change it must not register with a connection the playbook may not use.
	h.maybeRegisterADOWebhook(h.storedVCSConnection(c.Request.Context(), playbook), playbook.VCSRepository)

	jsonapi.WriteDocument(c, http.StatusOK, h.playbookResponse(c.Request.Context(), playbook))
}

// playbookRunsOtherwise reports whether writing columns changes where the playbook's jobs get what
// they run: its repository, connection, branch, path or source mode.
func playbookRunsOtherwise(playbook *models.AnsiblePlaybook, columns map[string]any) bool {
	changes := func(column string, stored any) bool {
		value, sent := columns[column]
		return sent && value != stored
	}
	connection, sent := columns["vcs_connection_id"]
	id, named := connection.(uuid.UUID)
	if sent && (named != (playbook.VCSConnectionID != nil) || named && id != *playbook.VCSConnectionID) {
		return true
	}
	// Cleared, it is a nil without a type, which is no repository either.
	sentID, bound := columns["vcs_repository_id"]
	repositoryID, _ := sentID.(*string)
	return changes("vcs_repository", playbook.VCSRepository) || changes("vcs_branch", playbook.VCSBranch) ||
		changes("playbook_path", playbook.PlaybookPath) || changes("source_mode", normalizeSourceMode(playbook.SourceMode)) ||
		bound && !reflect.DeepEqual(repositoryID, playbook.VCSRepositoryID)
}

// playbookInventoriesAccepted decides who may change what the playbook runs: its job templates run it on
// their inventories, so it takes job execute in the project of each that is of another project, as
// naming the inventory did. What is in the repository is no part of it, nor is a push.
//
// It reads through tx, which holds the playbook's row, so a template made on it meanwhile is seen or
// waits. So does a template given another inventory, and a constructed inventory given another input
// (PlaybookInventoryProjects). It writes the JSON:API error response and returns false when the caller may not.
func (h *PlaybookHandler) playbookInventoriesAccepted(c *gin.Context, tx *gorm.DB, userID, playbookID uuid.UUID) bool {
	ctx := c.Request.Context()
	projects, err := repository.NewAnsibleJobTemplateRepository(tx).PlaybookInventoryProjects(ctx, playbookID)
	for i := 0; err == nil && i < len(projects); i++ {
		var allowed bool
		allowed, err = h.rbacService.CheckAnsibleResourcePermission(ctx, userID, rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobExecute, &projects[i])
		if errors.Is(err, gorm.ErrRecordNotFound) {
			allowed, err = false, nil // the project is being deleted
		}
		if err == nil && !allowed {
			jsonapi.WriteError(c, http.StatusForbidden, jsonapi.TitleForbidden, playbookInventoriesForbidden)
			return false
		}
	}
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return false
	}
	return true
}

// DeletePlaybook deletes a playbook
// DELETE /api/v2/ansible/playbooks/:id
func (h *PlaybookHandler) DeletePlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// Fetch playbook to get ProjectID for RBAC check
	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, playbook.ProjectID, "You do not have permission to delete this playbook", "Playbook not found")
		return
	}

	// ?force=true cancels the unfinished jobs that use the playbook and cascades over the job
	// templates built on it, with their jobs, schedules and workflow nodes, and the schedules that
	// target the playbook. It deletes resources well beyond the playbook itself, so it additionally
	// requires org-level Ansible manage. The playbook has no direct org, so resolve it via its
	// project.
	if c.Query("force") == "true" {
		project, err := h.projectRepo.GetByID(playbook.ProjectID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve organization for force delete")
			return
		}
		canManage, err := h.rbacService.CheckOrgManageAnsible(c.Request.Context(), user.ID, project.OrganizationID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		if !canManage {
			apierror.RefuseInProject(c, h.rbacService, user.ID, playbook.ProjectID, "Force delete requires organization-level Ansible management permission", "Playbook not found")
			return
		}
		if err := h.playbookRepo.ForceDelete(id); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
				return
			}
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		c.Status(http.StatusNoContent)
		return
	}

	// Job templates built on the playbook and jobs that use it and have not finished block the
	// delete; the repository counts them under the playbook's row lock. Jobs that ran the playbook
	// keep their history, logs, results and events with the playbook link cleared
	// (fk_ansible_playbooks_jobs is SET NULL) and the playbook name they recorded at launch, as AWX
	// keeps the jobs of a deleted template. Schedules that target the playbook are nulled the same
	// way.
	if err := h.playbookRepo.Delete(id); err != nil {
		var inUse *repository.PlaybookInUseError
		if errors.As(err, &inUse) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", playbookInUseDetail(inUse))
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
			return
		}
		// A reference the row lock does not cover is refused by its foreign key.
		if detail, ok := deleteConflictDetail(err, playbookConflicts); ok {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", detail)
			return
		}

		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete playbook")
		return
	}

	c.Status(http.StatusNoContent)
}

// SyncPlaybook syncs a playbook from VCS
// POST /api/v2/ansible/playbooks/:id/actions/sync
func (h *PlaybookHandler) SyncPlaybook(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	playbook, err := h.playbookRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Playbook not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsiblePlaybook,
		playbook.ID.String(),
		rbac.PermissionAnsiblePlaybookWrite,
		&playbook.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, playbook.ProjectID, "You do not have permission to sync this playbook", "Playbook not found")
		return
	}

	// Check if playbook has VCS configuration
	if playbook.VCSConnectionID == nil || playbook.VCSRepository == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Playbook has no VCS connection configured")
		return
	}

	// The request's transaction shows the playbook as syncing. While the project is being deleted nothing
	// failed: the caller is told to ask again, and the last sync stays what it is.
	if h.workItems != nil {
		if _, err := h.workItems.RequestPlaybookSnapshot(c.Request.Context(), playbook, "manual"); err != nil {
			if errors.Is(err, ansible.ErrPlaybookNoVCSSource) {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Playbook has no VCS connection configured")
				return
			}
			if !errors.Is(err, repository.ErrWorkItemParentDeleting) {
				h.setSyncStatus(playbook, "failed", "Failed to request the sync: "+err.Error())
			}
			if answeredDeletedParent(c, err) {
				return
			}
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to request the sync")
			return
		}
	}
	playbook.LastSyncStatus, playbook.LastSyncError = "syncing", ""

	jsonapi.WriteDocument(c, http.StatusAccepted, h.playbookResponse(c.Request.Context(), playbook))
}

// ListTemplates lists all job templates for a project
// GET /api/v2/projects/:id/ansible/job-templates
func (h *PlaybookHandler) ListTemplates(c *gin.Context) {
	projectIDStr := c.Param("id")
	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
		return
	}

	// RBAC: check project-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		"",
		rbac.PermissionAnsibleJobTemplateRead,
		&projectID,
	)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Project not found")
		return
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, projectID, "You do not have permission to list job templates in this project", "Project not found")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	templates, total, err := h.templateRepo.ListByProject(projectID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list job templates")
		return
	}

	resources, err := h.templateResources(c, user.ID, templates)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job templates' runs")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jobTemplateListMeta(page, perPage, total))
}

// supportsLaunchPrompts tells a client of the job template lists that a template has the four prompt
// flags of its launch values (#1118), also when the list holds no template to read them from.
const supportsLaunchPrompts = "launch-prompts"

// supportsLaunchSourceMode tells the same client that a template has ask-source-mode-on-launch and a
// launch takes source-mode (#725).
const supportsLaunchSourceMode = "launch-source-mode"

// JobTemplateListMeta is the meta of a job template list. Supports names what the API can do that an
// earlier one could not.
type JobTemplateListMeta struct {
	jsonapi.PaginationMeta
	Supports []string `json:"supports"`
}

func jobTemplateListMeta(page, perPage int, total int64) JobTemplateListMeta {
	return JobTemplateListMeta{
		PaginationMeta: jsonapi.NewPaginationMeta(page, perPage, total), Supports: []string{supportsLaunchPrompts, supportsLaunchSourceMode},
	}
}

// ListTemplatesByOrganization lists all job templates for an organization
// GET /api/v2/organizations/:name/ansible/job-templates
func (h *PlaybookHandler) ListTemplatesByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to list job templates in this organization")
		return
	}

	page, perPage := jsonapi.PageParams(c, 20, 100)
	offset := (page - 1) * perPage

	// filter[playbook-id] narrows the list to one playbook's templates, so its detail page reads
	// them all without paging through the organization's.
	var playbookID *uuid.UUID
	if raw := c.Query("filter[playbook-id]"); raw != "" {
		id, parseErr := uuid.Parse(raw)
		if parseErr != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid filter[playbook-id]: must be a UUID")
			return
		}
		playbookID = &id
	}
	templates, total, err := h.templateRepo.ListByOrganizationAndPlaybook(org.ID, playbookID, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list job templates")
		return
	}

	resources, err := h.templateResources(c, user.ID, templates)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job templates' runs")
		return
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, resources, jobTemplateListMeta(page, perPage, total))
}

// GetTemplate retrieves a job template by ID
// GET /api/v2/ansible/job-templates/:id
func (h *PlaybookHandler) GetTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	// RBAC: check resource-level read permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		template.ID.String(),
		rbac.PermissionAnsibleJobTemplateRead,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You do not have permission to view this job template", "Job template not found")
		return
	}

	h.writeTemplate(c, user.ID, http.StatusOK, template)
}

// CreateTemplateByOrganization creates a new job template (org-scoped, TFE-compatible pattern)
// POST /api/v2/organizations/:name/ansible/job-templates
func (h *PlaybookHandler) CreateTemplateByOrganization(c *gin.Context) {
	orgName := c.Param("name")
	org, err := h.orgRepo.GetByName(orgName)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return
	}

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
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to create job templates in this organization")
		return
	}

	var req CreateJobTemplateRequest
	if !jsonapi.BindDocument(c, &req, "ansible-job-templates") {
		return
	}
	if strings.TrimSpace(req.Data.Attributes.Name) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name is required")
		return
	}
	if utf8.RuneCountInString(req.Data.Attributes.Name) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}

	// Parse playbook ID
	playbookID, err := uuid.Parse(req.Data.Relationships.Playbook.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
		return
	}

	// Determine project ID - from request body or the playbook's own
	var projectID uuid.UUID
	if req.Data.Relationships.Project.Data != nil && req.Data.Relationships.Project.Data.ID != "" {
		pid, err := uuid.Parse(req.Data.Relationships.Project.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID")
			return
		}
		// Validate project belongs to organization
		project, err := h.projectRepo.GetByID(pid)
		if err != nil || project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project not found or does not belong to this organization")
			return
		}
		projectID = pid
	} else {
		// A job runs a playbook of its own project only, so the playbook decides.
		playbook, err := h.playbookRepo.GetByID(playbookID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			apierror.Internal(c, "Failed to create job template", err)
			return
		}
		if err != nil || playbook.Project.OrganizationID != org.ID {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "playbook not found")
			return
		}
		projectID = playbook.ProjectID
	}

	// Parse inventory ID
	inventoryID, err := uuid.Parse(req.Data.Relationships.Inventory.Data.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
		return
	}

	// Parse credential ID (optional)
	var credentialIDs []uuid.UUID
	for _, ref := range req.Data.Relationships.Credentials.Data {
		cid, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
			return
		}
		credentialIDs = append(credentialIDs, cid)
	}

	// Parse agent pool ID (optional)
	var agentPoolID *uuid.UUID
	if req.Data.Relationships.AgentPool.Data != nil {
		apid, err := uuid.Parse(req.Data.Relationships.AgentPool.Data.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid agent pool ID")
			return
		}
		if !h.validateAgentPoolInOrg(c, apid, org.ID, projectID) {
			return
		}
		agentPoolID = &apid
	}

	attrs := req.Data.Attributes
	if refused := ansible.RefusedFields(ansible.CheckLaunchOptionLengths(&attrs.Limit, &attrs.Tags, &attrs.SkipTags)); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if detail := settings.CheckRunTimeout("timeout-seconds", req.Data.Attributes.TimeoutSeconds, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "timeout-seconds", detail)
		return
	}
	if refuseTemplateSchedule(c, &req.Data.Attributes.ScheduleEnabled, &req.Data.Attributes.ScheduleCron) {
		return
	}
	forks := 0
	if req.Data.Attributes.Forks != nil {
		forks = *req.Data.Attributes.Forks
	}
	if forks < 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "forks", "forks must be 0 or greater")
		return
	}
	if len(credentialIDs) > 0 && !authorizeCredentialUse(c, h.rbacService, user.ID, &projectID) {
		return
	}
	jobType, ok := templateJobType(c, req.Data.Attributes.JobType)
	if !ok {
		return
	}
	// First, so that no answer about the others tells an inventory the caller may not read from one that
	// does not exist.
	if !namedInventoryAccepted(c, h.jobRepo.DB(), h.rbacService, user.ID, org.ID, projectID, inventoryID, "") {
		return
	}

	if !h.templateReferentsAccepted(c, user.ID, projectID, &playbookID, &inventoryID, credentialIDs, "Failed to create job template") {
		return
	}

	template := &models.AnsibleJobTemplate{
		ProjectID:         projectID,
		PlaybookID:        playbookID,
		InventoryID:       inventoryID,
		AgentPoolID:       agentPoolID,
		Name:              req.Data.Attributes.Name,
		Description:       req.Data.Attributes.Description,
		ExtraVars:         req.Data.Attributes.ExtraVars,
		Limit:             req.Data.Attributes.Limit,
		Tags:              req.Data.Attributes.Tags,
		SkipTags:          req.Data.Attributes.SkipTags,
		Verbosity:         req.Data.Attributes.Verbosity,
		Forks:             forks,
		BecomeEnabled:     req.Data.Attributes.BecomeEnabled,
		DiffMode:          req.Data.Attributes.DiffMode,
		JobType:           jobType,
		TimeoutSeconds:    req.Data.Attributes.TimeoutSeconds,
		AllowSimultaneous: req.Data.Attributes.AllowSimultaneous,
		RetentionDays:     req.Data.Attributes.RetentionDays,
		JobSliceCount:     normalizeJobSliceCount(req.Data.Attributes.JobSliceCount),
	}
	if req.Data.Attributes.Enabled != nil {
		template.Disabled = !*req.Data.Attributes.Enabled
	}
	template.AskJobTypeOnLaunch = req.Data.Attributes.AskJobTypeOnLaunch
	template.AskDiffModeOnLaunch = req.Data.Attributes.AskDiffModeOnLaunch
	template.AskVariablesOnLaunch = req.Data.Attributes.AskVariablesOnLaunch
	template.AskLimitOnLaunch = req.Data.Attributes.AskLimitOnLaunch
	template.AskTagsOnLaunch = req.Data.Attributes.AskTagsOnLaunch
	template.AskSkipTagsOnLaunch = req.Data.Attributes.AskSkipTagsOnLaunch
	template.AskSourceModeOnLaunch = req.Data.Attributes.AskSourceModeOnLaunch

	if !h.applyTemplateLevelRefs(c, template, org.ID, req.Data.Attributes.RunImageID, req.Data.Attributes.IdentityBindingID) {
		return
	}
	if !h.checkTemplateIdentityOffered(c, template, nil, nil) {
		return
	}

	var prepare func(*gorm.DB) error
	if req.Data.Attributes.LaunchOnInventoryChange {
		template.LaunchOnInventoryChange = true
		mayLaunch, err := h.mayLaunchTemplates(c.Request.Context(), user.ID, projectID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
		prepare = func(tx *gorm.DB) error {
			if _, ok := h.boundTo(tx).applyInventoryTrigger(c, template, inventoryTriggerBefore{}, mayLaunch); !ok {
				return errUpdateAnswered
			}
			return nil
		}
	}

	if err := h.templateRepo.CreatePreparedWithCredentials(c.Request.Context(), template, credentialIDs, prepare); err != nil {
		if errors.Is(err, errUpdateAnswered) || writeExtraVarsNotStorable(c, err) {
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A job template with this name already exists in the project")
			return
		}
		var conflict *repository.CredentialSetConflictError
		if errors.As(err, &conflict) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", conflict.Error())
			return
		}
		logger.Warnf("Creating job template %q: %v", template.Name, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to create job template")
		return
	}

	// The template is saved: a playbook that cannot be read back only leaves playbook-source-mode null.
	if playbook, err := h.playbookRepo.GetByID(playbookID); err != nil {
		logger.Warnf("job template %s saved; reading its playbook for the response: %v", template.ID, err)
	} else {
		template.Playbook = *playbook
	}
	h.writeSavedTemplate(c, user.ID, http.StatusCreated, template)
}

// SetLevelRefs sets the checker of the run image and identity binding a template selects.
func (h *PlaybookHandler) SetLevelRefs(c *levelrefs.Checker) { h.levelRefs = c }

// applyTemplateLevelRefs sets the run image (an Ansible one) and identity binding a template selects
// (#933, D0, D6, D8), writing the 422 and returning false on an invalid one.
func (h *PlaybookHandler) applyTemplateLevelRefs(c *gin.Context, t *models.AnsibleJobTemplate, orgID uuid.UUID, runImage, binding *string) bool {
	if runImage == nil && binding == nil {
		return true
	}
	if h.levelRefs == nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "run images and identity bindings are not configured")
		return false
	}
	img, set, err := h.levelRefs.RunImage(orgID, models.RunImageKindAnsible, runImage)
	if err == nil && set {
		t.RunImageID = img
	}
	if err == nil {
		var b *uuid.UUID
		if b, set, err = h.levelRefs.IdentityBinding(orgID, binding); err == nil && set {
			t.IdentityBindingID = b
		}
	}
	if err != nil {
		if errors.Is(err, levelrefs.ErrInvalid) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// checkTemplateIdentityOffered refuses a save that leaves the template an identity binding the pool
// its jobs run on does not offer (#933, D8, AC44), with the 422 a job of it would get: a binding of
// another pool, set here or inherited from the project or organization, or a move to a pool that
// does not offer it. An update that changes neither the binding nor the pool (beforeBinding,
// beforePool, captured when the template was loaded) is not checked, so an unrelated edit is never
// refused; a create passes nil for both and is always checked. It writes the response and returns
// false on a refusal.
func (h *PlaybookHandler) checkTemplateIdentityOffered(c *gin.Context, t *models.AnsibleJobTemplate, beforeBinding, beforePool **uuid.UUID) bool {
	if beforeBinding != nil && sameUUID(*beforeBinding, t.IdentityBindingID) && sameUUID(*beforePool, t.AgentPoolID) {
		return true
	}
	if h.levelRefs == nil {
		return true
	}
	project, err := h.projectRepo.GetByID(t.ProjectID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	binding := settings.EffectiveTemplateIdentity(t, project, &project.Organization).Value
	pool := settings.EffectiveJobPool(t, project).Value
	if err := h.levelRefs.Offered(project.OrganizationID, binding, pool); err != nil {
		if errors.Is(err, repository.ErrBindingNotOffered) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
		} else {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		}
		return false
	}
	return true
}

// templateCredentialUse is what a job of the template hands the template's credentials to: the
// inventory, whose hosts are offered them, the playbook that runs with them, the run image, which is
// the program that receives them, and the agent pool, whose launcher does. UpdateTemplate also
// checks for a change in extra variable values or newly enabled privilege escalation. The
// identity binding is no part of it: a job runs on the pool its template, project or organization
// gives it (resolveLaunchPool), and a binding of another pool is refused there, so a binding cannot
// move the credentials to another launcher.
//
// The referents are compared by ID: what changes behind an ID, or a default the template inherits,
// is decided by whoever may change that.
func templateCredentialUse(t *models.AnsibleJobTemplate) (string, error) {
	raw, err := json.Marshal(struct {
		InventoryID, PlaybookID uuid.UUID
		RunImageID, AgentPoolID *uuid.UUID
	}{t.InventoryID, t.PlaybookID, t.RunImageID, t.AgentPoolID})
	if err != nil {
		return "", fmt.Errorf("reading what the credentials of job template %s are used with: %w", t.ID, err)
	}
	return string(raw), nil
}

// waitingJobsHoldCredentials reports whether a job of the template that holds credentials is pending
// or running. Such a job has its own copy of the credentials and takes the run image the template
// names when it is placed, so changing that is a use of those credentials although the template
// holds none any more. Its pool is the one stored on it at launch, which a template edit does not move.
//
// This goes when a waiting job keeps the settings it was launched with
// (docs/internal/plans/features/ansible/waiting-job-keeps-its-playbook-snapshot.md).
func waitingJobsHoldCredentials(tx *gorm.DB, templateID uuid.UUID) (bool, error) {
	var waiting bool
	err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM ansible_jobs WHERE template_id = ? AND status IN ?
		AND EXISTS (SELECT 1 FROM ansible_job_credentials WHERE ansible_job_id = ansible_jobs.id))`,
		templateID, []models.AnsibleJobStatus{models.AnsibleJobStatusPending, models.AnsibleJobStatusRunning}).Scan(&waiting).Error
	if err != nil {
		return false, fmt.Errorf("reading whether jobs of job template %s that hold credentials have not finished: %w", templateID, err)
	}
	return waiting, nil
}

// mayReadPlaybook reports whether the caller may read the playbook an edit of a template of the
// project names; one it names not at all is readable. A playbook is one of the template's own project
// or is refused as a referent, so playbook read is asked there. When it cannot tell, it writes a 500
// and ok is false.
func (h *PlaybookHandler) mayReadPlaybook(c *gin.Context, userID, projectID uuid.UUID, playbookID *uuid.UUID) (allowed, ok bool) {
	if playbookID == nil {
		return true, true
	}
	allowed, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(), userID, rbac.ResourceTypeAnsiblePlaybook, playbookID.String(), rbac.PermissionAnsiblePlaybookRead, &projectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false, false
	}
	return allowed, true
}

// runsOtherwise reports whether a job of the template runs something else after an edit than before it, or
// runs it in another way. Such an edit takes what naming the template's inventory takes
// (namedInventoryAccepted). The name, the description, when and how often it runs, and how the work is
// divided are no part of it. The inventory and the credential set are compared by the caller.
func runsOtherwise(before, after *models.AnsibleJobTemplate) (bool, error) {
	type run struct {
		playbook                                                            uuid.UUID
		limit, tags, skipTags                                               string
		jobType                                                             models.AnsibleJobType
		verbosity                                                           int
		become, diff                                                        bool
		askJobType, askDiff, askVars, askLimit, askTags, askSkip, askSource bool
	}
	of := func(t *models.AnsibleJobTemplate) run {
		return run{
			t.PlaybookID, t.Limit, t.Tags, t.SkipTags, t.JobType, t.Verbosity, t.BecomeEnabled, t.DiffMode,
			t.AskJobTypeOnLaunch, t.AskDiffModeOnLaunch, t.AskVariablesOnLaunch, t.AskLimitOnLaunch, t.AskTagsOnLaunch, t.AskSkipTagsOnLaunch, t.AskSourceModeOnLaunch,
		}
	}
	if of(before) != of(after) || !sameUUID(before.RunImageID, after.RunImageID) || !sameUUID(before.AgentPoolID, after.AgentPoolID) ||
		!sameUUID(before.IdentityBindingID, after.IdentityBindingID) {
		return true, nil
	}
	// As the job gets them: Ansible tells 1 from 1.0, which are one value to the database.
	was, err := json.Marshal(before.ExtraVars)
	if err != nil {
		return false, fmt.Errorf("comparing job template extra variables: %w", err)
	}
	is, err := json.Marshal(after.ExtraVars)
	if err != nil {
		return false, fmt.Errorf("comparing job template extra variables: %w", err)
	}
	return !bytes.Equal(was, is), nil
}

// sameCredentials reports whether held is exactly the set ids names.
func sameCredentials(held []models.AnsibleCredential, ids []uuid.UUID) bool {
	want := map[uuid.UUID]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for i := range held {
		if !want[held[i].ID] {
			return false
		}
	}
	return len(held) == len(want)
}

func sameUUID(a, b *uuid.UUID) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

// errUpdateAnswered marks a locked update whose apply has already written the error response: the
// transaction rolls back and the handler writes nothing more.
var errUpdateAnswered = errors.New("job template update answered")

// boundTo is a copy of h whose repositories and checkers read through tx, the transaction that
// holds a row lock for an update, so a locked update makes every read on that one connection
// (#1330, D2).
func (h *PlaybookHandler) boundTo(tx *gorm.DB) *PlaybookHandler {
	b := *h
	b.templateRepo = repository.NewAnsibleJobTemplateRepository(tx)
	b.projectRepo = repository.NewProjectRepository(tx)
	b.rbacService = h.rbacService.On(tx)
	if h.agentPoolRepo != nil {
		b.agentPoolRepo = repository.NewAgentPoolRepository(tx)
	}
	if h.levelRefs != nil {
		b.levelRefs = levelrefs.New(tx)
	}
	if h.vcsConnectionRepo != nil {
		b.vcsConnectionRepo = repository.NewVCSConnectionRepository(tx)
	}
	return &b
}

// UpdateTemplate updates a job template
// PATCH /api/v2/ansible/job-templates/:id
//
// The edit runs under the template's row lock (AnsibleJobTemplateRepository.UpdateLocked) and
// writes only the columns the request names and the ones derived from them, so it never puts back
// a value another writer changed after this request started (#1330). The checks run against the
// locked row, and a credential set the request sends replaces the old one in the same transaction.
func (h *PlaybookHandler) UpdateTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	// The project a template belongs to never changes, so this read only serves the permission check.
	current, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		current.ID.String(),
		rbac.PermissionAnsibleJobTemplateWrite,
		&current.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, current.ProjectID, "You do not have permission to update this job template", "Job template not found")
		return
	}

	var req UpdateJobTemplateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}
	if req.Data.Type != "ansible-job-templates" {
		jsonapi.WriteWrongType(c, "ansible-job-templates", req.Data.Type)
		return
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, current.ID) {
		return
	}

	// Everything that can be read from the request alone is checked before the lock is taken.
	attrs := req.Data.Attributes
	if attrs.Name != nil && strings.TrimSpace(*attrs.Name) == "" {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name is required")
		return
	}
	if utf8.RuneCountInString(derefString(attrs.Name)) > 255 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "name", "name must be at most 255 characters")
		return
	}
	if refused := ansible.RefusedFields(ansible.CheckLaunchOptionLengths(attrs.Limit, attrs.Tags, attrs.SkipTags)); len(refused) != 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", refused[0].Field, refused[0].Detail)
		return
	}
	if refuseTemplateSchedule(c, attrs.ScheduleEnabled, attrs.ScheduleCron) {
		return
	}
	if attrs.TimeoutSeconds != nil {
		if detail := settings.CheckRunTimeout("timeout-seconds", *attrs.TimeoutSeconds, settings.RunTimeoutLimits(os.Getenv).Max); detail != "" {
			jsonapi.WriteAttributeError(c, "Unprocessable Entity", "timeout-seconds", detail)
			return
		}
	}
	if attrs.Forks != nil && *attrs.Forks < 0 {
		jsonapi.WriteAttributeError(c, "Unprocessable Entity", "forks", "forks must be 0 or greater")
		return
	}
	var newPlaybookID, newInventoryID, newPoolID *uuid.UUID
	clearPool := false
	rels := &req.Data.Relationships
	switch {
	case rels.Playbook.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.playbook.data", "a job template needs a playbook")
		return
	case rels.Inventory.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.inventory.data", "a job template needs an inventory")
		return
	case rels.Credentials.Data.Null:
		jsonapi.WriteNullRefused(c, "data.relationships.credentials.data", "send an empty list to detach every credential")
		return
	}
	if rels.Playbook.Data.Present {
		pbid, err := uuid.Parse(rels.Playbook.Data.Value.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid playbook ID")
			return
		}
		newPlaybookID = &pbid
	}
	if rels.Inventory.Data.Present {
		iid, err := uuid.Parse(rels.Inventory.Data.Value.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid inventory ID")
			return
		}
		newInventoryID = &iid
	}
	if rels.AgentPool.Data.Present {
		if rels.AgentPool.Data.Value.ID == "" { // null or an empty id
			clearPool = true
		} else {
			apid, err := uuid.Parse(rels.AgentPool.Data.Value.ID)
			if err != nil {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid agent pool ID")
				return
			}
			newPoolID = &apid
		}
	}
	// Credential set update. Omitting the relationship leaves the set alone; sending it (including
	// an empty array) replaces it wholesale.
	credentialsProvided := rels.Credentials.Data.Present
	var credentialIDs []uuid.UUID
	for _, ref := range rels.Credentials.Data.Value {
		cid, err := uuid.Parse(ref.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid credential ID")
			return
		}
		credentialIDs = append(credentialIDs, cid)
	}
	// Whether the caller may use credentials decides two things on the locked row: whether the edit
	// may add one, and whether it may change what the set it keeps is used with (templateCredentialUse).
	namesCredentialUse := attrs.ExtraVars != nil || attrs.RunImageID.Present || attrs.BecomeEnabled != nil ||
		newPlaybookID != nil || newInventoryID != nil || clearPool || newPoolID != nil
	mayUseCreds := false
	if credentialsProvided || namesCredentialUse {
		var ok bool
		if mayUseCreds, ok = mayUseCredentials(c, h.rbacService, user.ID, &current.ProjectID); !ok {
			return
		}
	}
	// Naming a playbook is using it, so one the edit newly names takes read on it. Whether it is new is
	// decided on the locked row, as is what the edit needs for the inventory.
	readsPlaybook, ok := h.mayReadPlaybook(c, user.ID, current.ProjectID, newPlaybookID)
	if !ok {
		return
	}

	// Enabling the setting, re-enabling a template, or changing the inventory can require execute
	// permission. The locked row determines whether the edit activates the trigger.
	mayLaunch := false
	if newInventoryID != nil || (attrs.LaunchOnInventoryChange != nil && *attrs.LaunchOnInventoryChange) ||
		(attrs.Enabled != nil && *attrs.Enabled) {
		if mayLaunch, err = h.mayLaunchTemplates(c.Request.Context(), user.ID, current.ProjectID); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
	}

	updatedTemplate, err := h.templateRepo.UpdateLocked(c.Request.Context(), id, func(tx *gorm.DB, template *models.AnsibleJobTemplate) (map[string]any, error) {
		b := h.boundTo(tx)
		before := *template
		beforeBinding, beforePool := template.IdentityBindingID, template.AgentPoolID
		beforeTrigger := inventoryTriggerOf(template)
		beforeRunImage, beforeBecome := template.RunImageID, template.BecomeEnabled
		beforeExtraVars := template.ExtraVars
		usedWith, err := templateCredentialUse(template)
		if err != nil {
			return nil, err
		}
		columns := map[string]any{}
		set := func(column string, value any) { columns[column] = value }

		if attrs.Name != nil {
			template.Name = *attrs.Name
			set("name", template.Name)
		}
		if attrs.Description != nil {
			template.Description = *attrs.Description
			set("description", template.Description)
		}
		if attrs.ExtraVars != nil {
			if err := models.CheckStorable(tx, models.InventoryVariables(*attrs.ExtraVars)); err != nil {
				return nil, fmt.Errorf("checking job template extra variables: %w", err)
			}
			template.ExtraVars = *attrs.ExtraVars
			set("extra_vars", template.ExtraVars)
		}
		if attrs.Limit != nil {
			template.Limit = *attrs.Limit
			set("limit", template.Limit)
		}
		if attrs.Tags != nil {
			template.Tags = *attrs.Tags
			set("tags", template.Tags)
		}
		if attrs.SkipTags != nil {
			template.SkipTags = *attrs.SkipTags
			set("skip_tags", template.SkipTags)
		}
		if attrs.Verbosity != nil {
			template.Verbosity = *attrs.Verbosity
			set("verbosity", template.Verbosity)
		}
		if attrs.Forks != nil {
			template.Forks = *attrs.Forks
			set("forks", template.Forks)
		}
		if attrs.BecomeEnabled != nil {
			template.BecomeEnabled = *attrs.BecomeEnabled
			set("become_enabled", template.BecomeEnabled)
		}
		if attrs.DiffMode != nil {
			template.DiffMode = *attrs.DiffMode
			set("diff_mode", template.DiffMode)
		}
		if attrs.JobType != nil {
			// An update names the job type it sets: an empty one is refused, never read as the
			// create default, which would turn a check template into a run template (#1376).
			if *attrs.JobType == "" {
				jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity",
					`job-type "" is not a job template's job type; use run or check`)
				return nil, errUpdateAnswered
			}
			jobType, ok := templateJobType(c, *attrs.JobType)
			if !ok {
				return nil, errUpdateAnswered
			}
			template.JobType = jobType
			set("job_type", template.JobType)
		}
		if attrs.AskJobTypeOnLaunch != nil {
			template.AskJobTypeOnLaunch = *attrs.AskJobTypeOnLaunch
			set("ask_job_type_on_launch", template.AskJobTypeOnLaunch)
		}
		if attrs.AskDiffModeOnLaunch != nil {
			template.AskDiffModeOnLaunch = *attrs.AskDiffModeOnLaunch
			set("ask_diff_mode_on_launch", template.AskDiffModeOnLaunch)
		}
		if attrs.AskVariablesOnLaunch != nil {
			template.AskVariablesOnLaunch = *attrs.AskVariablesOnLaunch
			set("ask_variables_on_launch", template.AskVariablesOnLaunch)
		}
		if attrs.AskLimitOnLaunch != nil {
			template.AskLimitOnLaunch = *attrs.AskLimitOnLaunch
			set("ask_limit_on_launch", template.AskLimitOnLaunch)
		}
		if attrs.AskTagsOnLaunch != nil {
			template.AskTagsOnLaunch = *attrs.AskTagsOnLaunch
			set("ask_tags_on_launch", template.AskTagsOnLaunch)
		}
		if attrs.AskSkipTagsOnLaunch != nil {
			template.AskSkipTagsOnLaunch = *attrs.AskSkipTagsOnLaunch
			set("ask_skip_tags_on_launch", template.AskSkipTagsOnLaunch)
		}
		if attrs.AskSourceModeOnLaunch != nil {
			template.AskSourceModeOnLaunch = *attrs.AskSourceModeOnLaunch
			set("ask_source_mode_on_launch", template.AskSourceModeOnLaunch)
		}
		if attrs.ScheduleEnabled != nil {
			template.ScheduleEnabled = *attrs.ScheduleEnabled
			set("schedule_enabled", template.ScheduleEnabled)
		}
		if attrs.ScheduleCron != nil {
			template.ScheduleCron = *attrs.ScheduleCron
			set("schedule_cron", template.ScheduleCron)
		}
		if attrs.Enabled != nil {
			template.Disabled = !*attrs.Enabled
			set("disabled", template.Disabled)
		}
		if attrs.TimeoutSeconds != nil {
			template.TimeoutSeconds = *attrs.TimeoutSeconds
			set("timeout_seconds", template.TimeoutSeconds)
		}
		if attrs.RunImageID.Present || attrs.IdentityBindingID.Present {
			if !b.applyTemplateLevelRefs(c, template, template.Project.OrganizationID, attrs.RunImageID.Pointer(), attrs.IdentityBindingID.Pointer()) {
				return nil, errUpdateAnswered
			}
			if attrs.RunImageID.Present {
				set("run_image_id", template.RunImageID)
			}
			if attrs.IdentityBindingID.Present {
				set("identity_binding_id", template.IdentityBindingID)
			}
		}
		if attrs.AllowSimultaneous != nil {
			template.AllowSimultaneous = *attrs.AllowSimultaneous
			set("allow_simultaneous", template.AllowSimultaneous)
		}
		if attrs.RetentionDays != nil {
			if *attrs.RetentionDays < 0 {
				template.RetentionDays = nil // inherit the organization setting
			} else {
				template.RetentionDays = attrs.RetentionDays
			}
			set("retention_days", template.RetentionDays)
		}
		if attrs.JobSliceCount != nil {
			template.JobSliceCount = normalizeJobSliceCount(*attrs.JobSliceCount)
			set("job_slice_count", template.JobSliceCount)
		}
		if attrs.LaunchOnWebhook != nil {
			template.LaunchOnWebhook = *attrs.LaunchOnWebhook
			set("launch_on_webhook", template.LaunchOnWebhook)
		}
		if attrs.LaunchOnInventoryChange != nil {
			template.LaunchOnInventoryChange = *attrs.LaunchOnInventoryChange
			set("launch_on_inventory_change", template.LaunchOnInventoryChange)
		}
		if attrs.AllowCallbacks != nil {
			wasAllowed := template.AllowCallbacks
			template.AllowCallbacks = *attrs.AllowCallbacks
			set("allow_callbacks", template.AllowCallbacks)
			// Turning callbacks on generates a key and turning them off discards it, so off and on
			// again replaces a key. The locked row says which of the two this is.
			switch {
			case !template.AllowCallbacks:
				template.HostConfigKey = ""
				set("host_config_key", "")
			case !wasAllowed || template.HostConfigKey == "":
				key, err := generateHostConfigKey()
				if err != nil {
					jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to generate host config key")
					return nil, errUpdateAnswered
				}
				template.HostConfigKey = key
				set("host_config_key", template.HostConfigKey)
			}
		}
		// A changed playbook is held to the template's project below. The stored one is not checked
		// again: a client sends it with every update, and a template stored before the check may
		// hold one of another project, whose other settings must stay editable.
		if newPlaybookID != nil && *newPlaybookID == template.PlaybookID {
			newPlaybookID = nil
		}
		if newPlaybookID != nil {
			if !readsPlaybook {
				return nil, &ansible.ProjectReferentError{Resource: "playbook", ProjectID: template.ProjectID}
			}
			template.PlaybookID = *newPlaybookID
			set("playbook_id", template.PlaybookID)
		}
		if newInventoryID != nil {
			// The stored inventory is sent with every update and stays editable around, like the playbook.
			if *newInventoryID != template.InventoryID &&
				!namedInventoryAccepted(c, tx, b.rbacService, user.ID, template.Project.OrganizationID, template.ProjectID, *newInventoryID, "") {
				return nil, errUpdateAnswered
			}
			template.InventoryID = *newInventoryID
			set("inventory_id", template.InventoryID)
		}
		if clearPool {
			template.AgentPoolID = nil
			set("agent_pool_id", nil)
		} else if newPoolID != nil {
			if !b.validateAgentPoolInOrg(c, *newPoolID, template.Project.OrganizationID, template.ProjectID) {
				return nil, errUpdateAnswered
			}
			template.AgentPoolID = newPoolID
			set("agent_pool_id", *newPoolID)
		}

		// Keeping what the locked template holds takes no more than editing it; adding does, and so
		// does changing what a kept set is used with. An edit that empties the set may change that.
		// keepsCredentials is set for a caller who may not use credentials and leaves the template one.
		keepsCredentials := false
		if !mayUseCreds && (len(credentialIDs) > 0 || namesCredentialUse) {
			held, err := b.templateRepo.ListCredentials(template.ID)
			if err != nil {
				return nil, fmt.Errorf("listing the credentials of job template %s: %w", template.ID, err)
			}
			if slices.ContainsFunc(credentialIDs, func(cid uuid.UUID) bool {
				return !slices.ContainsFunc(held, func(cred models.AnsibleCredential) bool { return cred.ID == cid })
			}) {
				refuseCredentialUse(c)
				return nil, errUpdateAnswered
			}
			keepsCredentials = len(held) > 0
			if credentialsProvided {
				keepsCredentials = len(credentialIDs) > 0
			}
		}

		// What the update changes the template to name is held to the template's project and
		// organization before anything is written. A relationship the request left out is not checked.
		err = ansible.CheckTemplateReferentsOn(c.Request.Context(), tx, template.ProjectID, newPlaybookID, newInventoryID, credentialIDs)
		if _, ok := errors.AsType[*ansible.ProjectReferentError](err); ok {
			return nil, err
		}
		if !referentsAccepted(c, err, "Failed to update job template") {
			return nil, errUpdateAnswered
		}
		// After the referents: what the edit may not name at all is answered as that, whoever asks.
		// Turning privilege escalation on is a new use of a kept become password; leaving it on or
		// turning it off is none.
		if keepsCredentials {
			now, err := templateCredentialUse(template)
			if err != nil {
				return nil, err
			}
			sameExtraVars := true
			if attrs.ExtraVars != nil {
				sameExtraVars, err = models.EqualVariables(models.InventoryVariables(beforeExtraVars), models.InventoryVariables(template.ExtraVars))
				if err != nil {
					return nil, fmt.Errorf("comparing job template extra variables: %w", err)
				}
			}
			if now != usedWith || !sameExtraVars || (!beforeBecome && template.BecomeEnabled) {
				refuseCredentialUse(c)
				return nil, errUpdateAnswered
			}
		}
		// Changing what runs on the inventory the template keeps takes what naming it takes. One the
		// edit newly names was asked about above.
		if template.InventoryID == before.InventoryID {
			otherwise, err := runsOtherwise(&before, template)
			if err != nil {
				return nil, err
			}
			if (otherwise || (credentialsProvided && !sameCredentials(before.Credentials, credentialIDs))) &&
				!namedInventoryAccepted(c, tx, b.rbacService, user.ID, template.Project.OrganizationID, template.ProjectID, template.InventoryID, "") {
				return nil, errUpdateAnswered
			}
		}
		// An edit that leaves the template no credentials may change everything, except the one
		// thing a job that has not finished still takes from the template: its run image
		// (waitingJobsHoldCredentials). The job's pool was stored on it at launch.
		if !mayUseCreds && !keepsCredentials && !sameUUID(beforeRunImage, template.RunImageID) {
			waiting, err := waitingJobsHoldCredentials(tx, template.ID)
			if err != nil {
				return nil, err
			}
			if waiting {
				jsonapi.WriteError(c, http.StatusForbidden, "Forbidden",
					"Jobs of this job template that hold credentials have not finished. Until they have, changing its run image takes permission to use credentials in this project; try again once they are done.")
				return nil, errUpdateAnswered
			}
		}
		if !b.checkTemplateIdentityOffered(c, template, &beforeBinding, &beforePool) {
			return nil, errUpdateAnswered
		}
		baseline, ok := b.applyInventoryTrigger(c, template, beforeTrigger, mayLaunch)
		if !ok {
			return nil, errUpdateAnswered
		}
		for column, value := range baseline {
			set(column, value)
		}

		if credentialsProvided && h.credentialRepo != nil {
			if err := b.templateRepo.ReplaceCredentials(template.ID, credentialIDs); err != nil {
				var conflict *repository.CredentialSetConflictError
				if errors.As(err, &conflict) {
					jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", conflict.Error())
				} else {
					logger.Warnf("Failed to replace the credentials of template %s: %v", template.ID, err)
					jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update the job template's credentials")
				}
				return nil, errUpdateAnswered
			}
		}
		return columns, nil
	})
	switch {
	case writeExtraVarsNotStorable(c, err):
		return
	case answeredProjectReferent(c, err, h.projectRepo, h.rbacService, user.ID, "the playbook's project"):
		return
	case errors.Is(err, errUpdateAnswered):
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	case repository.IsUniqueViolation(err):
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, "A job template with this name already exists in the project")
		return
	case err != nil:
		logger.Warnf("Failed to update job template %s: %v", id, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to update job template")
		return
	}

	// The template as this transaction stored it, with its relationships, read back before commit
	// (R-4 F-08); its recent runs are read from the jobs, which the edit does not change.
	h.writeSavedTemplate(c, user.ID, http.StatusOK, updatedTemplate)
}

// DeleteTemplate deletes a job template
// DELETE /api/v2/ansible/job-templates/:id
func (h *PlaybookHandler) DeleteTemplate(c *gin.Context) {
	idStr := c.Param("id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid job template ID")
		return
	}

	// Fetch template to get ProjectID for RBAC check
	template, err := h.templateRepo.GetByID(id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	}

	// RBAC: check resource-level write permission
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	hasPermission, err := h.rbacService.CheckAnsibleResourcePermission(
		c.Request.Context(),
		user.ID,
		rbac.ResourceTypeAnsibleJobTemplate,
		template.ID.String(),
		rbac.PermissionAnsibleJobTemplateWrite,
		&template.ProjectID,
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, template.ProjectID, "You do not have permission to delete this job template", "Job template not found")
		return
	}

	// Its schedules and jobs go with it.
	err = h.templateRepo.DeleteWithJobs(id)
	var inUse *repository.JobTemplateInUseError
	switch {
	case errors.As(err, &inUse):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", fmt.Sprintf("Cannot delete job template: %d of its job(s) have not finished. "+
			"Wait for the jobs to finish. A user with permission to execute a job can cancel it. After cancellation, wait for the execution to stop.", inUse.UnfinishedJobs))
		return
	case errors.Is(err, repository.ErrJobStepUnsettled):
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "A workflow step is still collecting a job's result. Try deleting the job template again once the step finishes.")
		return
	case errors.Is(err, gorm.ErrRecordNotFound):
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Job template not found")
		return
	case err != nil:
		logger.Errorf("Failed to delete job template %s: %v", id, err)
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete job template")
		return
	}

	c.Status(http.StatusNoContent)
}

// formatPlaybookResponse formats a playbook for JSON:API response
//
// conn is the connection the response describes by its provider and account name, or nil for
// none. It is the caller's to supply and is not taken from the association the playbook was
// loaded with: that association is whatever row the playbook names, and a playbook row stored
// before a write checked its connection may name one of another organization. A handler
// supplies the connection held to the playbook's organization (PlaybookHandler.playbookResponse).
//
// subject and author describe the published snapshot's commit (PlaybookHandler.playbookResponse).
func formatPlaybookResponse(playbook *models.AnsiblePlaybook, conn *models.VCSConnection, subject, author string) jsonapi.Resource[PlaybookAttributes] {
	vcsProvider := ""
	vcsAccountName := ""
	if conn != nil {
		vcsProvider = string(conn.Provider)
		vcsAccountName = conn.AccountName
	} else if playbook.VCSConnectionID == nil {
		if playbook.VCSDetachedProvider != nil {
			vcsProvider = string(*playbook.VCSDetachedProvider)
		}
		if playbook.VCSDetachedAccountName != nil {
			vcsAccountName = *playbook.VCSDetachedAccountName
		}
	}

	attributes := PlaybookAttributes{
		Attributes:          vcsbinding.Describe(playbook.VCSRepository, playbook.VCSConnectionID, playbook.VCSRepositoryID, playbook.VCSRepositoryCurrent, playbook.VCSRepositoryStatus),
		Name:                playbook.Name,
		Description:         playbook.Description,
		VCSRepository:       playbook.VCSRepository,
		VCSBranch:           playbook.VCSBranch,
		VCSProvider:         vcsProvider,
		VCSAccountName:      vcsAccountName,
		PlaybookPath:        playbook.PlaybookPath,
		SourceMode:          playbook.SourceMode,
		UpdateCacheTimeout:  playbook.UpdateCacheTimeout,
		LastSyncStatus:      playbook.LastSyncStatus,
		LastSyncCommit:      playbook.LastSyncCommit,
		LastSyncError:       playbook.LastSyncError,
		CachedCommit:        playbook.CachedCommit,
		CachedCommitSubject: subject,
		CachedCommitAuthor:  author,
		SnapshotCurrent:     playbook.SnapshotCurrent(),
		CachedSizeBytes:     playbook.CachedSizeBytes,
		CreatedAt:           jsonapi.FormatTime(playbook.CreatedAt),
		UpdatedAt:           jsonapi.FormatTime(playbook.UpdatedAt),
	}
	if playbook.LastSyncAt != nil {
		v := jsonapi.FormatTime(*playbook.LastSyncAt)
		attributes.LastSyncAt = &v
	}
	if playbook.CachedAt != nil {
		v := jsonapi.FormatTime(*playbook.CachedAt)
		attributes.CachedAt = &v
	}

	relationships := PlaybookRelationships{
		Project: jsonapi.ToOne(playbook.ProjectID.String(), "projects"),
	}
	if playbook.VCSConnectionID != nil {
		r := jsonapi.ToOne(playbook.VCSConnectionID.String(), "vcs-connections")
		relationships.VCSConnection = &r
	}

	return jsonapi.Resource[PlaybookAttributes]{
		ID:            playbook.ID.String(),
		Type:          "ansible-playbooks",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// playbookResponse formats a playbook, describing its VCS connection only when that connection
// belongs to the playbook's organization (storedVCSConnection). It is how every handler renders
// a playbook, a list included.
func (h *PlaybookHandler) playbookResponse(ctx context.Context, playbook *models.AnsiblePlaybook) jsonapi.Resource[PlaybookAttributes] {
	var subject, author string
	if playbook.PublishedSnapshotID != nil {
		var err error
		if subject, author, err = h.playbookRepo.PublishedCommit(*playbook.PublishedSnapshotID); err != nil {
			// The description is informative: the playbook still renders without it.
			logger.Warnf("playbook %s: %v", playbook.ID, err)
		}
	}
	return formatPlaybookResponse(playbook, h.storedVCSConnection(ctx, playbook), subject, author)
}

// playbooksResponse formats multiple playbooks for JSON:API response
func (h *PlaybookHandler) playbooksResponse(ctx context.Context, playbooks []models.AnsiblePlaybook) []jsonapi.Resource[PlaybookAttributes] {
	result := make([]jsonapi.Resource[PlaybookAttributes], len(playbooks))
	for i := range playbooks {
		result[i] = h.playbookResponse(ctx, &playbooks[i])
	}
	return result
}

// templateReferentsAccepted holds what a job template is about to name to its project and the
// project's organization, and answers the request when it may not name it. It reports whether the
// handler may go on to store the template.
//
// The rule is the job service's (JobService.CheckTemplateReferents), since the job service is
// what launches the template later. A nil playbook or inventory is one the request does not
// change. A row it may not name gets the same 400 as one that does not exist.
func (h *PlaybookHandler) templateReferentsAccepted(c *gin.Context, userID, projectID uuid.UUID, playbookID, inventoryID *uuid.UUID, credentialIDs []uuid.UUID, failure string) bool {
	err := h.jobService.CheckTemplateReferents(c.Request.Context(), projectID, playbookID, inventoryID, credentialIDs)
	return !answeredProjectReferent(c, err, h.projectRepo, h.rbacService, userID, "the playbook's project") && referentsAccepted(c, err, failure)
}

// launchableSourceMode is the source mode a launch of playbook runs when it names none, or nil when the
// playbook has no repository to choose a mode for.
func launchableSourceMode(playbook *models.AnsiblePlaybook) *string {
	if playbook.SnapshotSource() == "" {
		return nil
	}
	mode := models.PlaybookSourceModeCached
	if playbook.SourceMode == models.PlaybookSourceModeFresh {
		mode = models.PlaybookSourceModeFresh
	}
	return &mode
}

// formatJobTemplateResponse formats a job template, loaded with its playbook, for JSON:API response
func formatJobTemplateResponse(template *models.AnsibleJobTemplate) jsonapi.Resource[JobTemplateAttributes] {
	relationships := JobTemplateRelationships{
		Project:   jsonapi.ToOne(template.ProjectID.String(), "projects"),
		Playbook:  jsonapi.ToOne(template.PlaybookID.String(), "ansible-playbooks"),
		Inventory: jsonapi.ToOne(template.InventoryID.String(), "ansible-inventories"),
	}
	if len(template.Credentials) > 0 {
		refs := make([]jsonapi.ResourceID, 0, len(template.Credentials))
		for _, cred := range template.Credentials {
			refs = append(refs, jsonapi.ResourceID{ID: cred.ID.String(), Type: "ansible-credentials"})
		}
		relationships.Credentials = &jsonapi.ManyRelationship{Data: refs}
	}
	if template.AgentPoolID != nil {
		r := jsonapi.ToOne(template.AgentPoolID.String(), "agent-pools")
		relationships.AgentPool = &r
	}

	extraVars := template.ExtraVars
	if extraVars == nil {
		extraVars = models.ExtraVariables{}
	}
	return jsonapi.Resource[JobTemplateAttributes]{
		ID:   template.ID.String(),
		Type: "ansible-job-templates",
		Attributes: JobTemplateAttributes{
			Name:                       template.Name,
			Description:                template.Description,
			ExtraVars:                  extraVars,
			Limit:                      template.Limit,
			Tags:                       template.Tags,
			SkipTags:                   template.SkipTags,
			Verbosity:                  template.Verbosity,
			Forks:                      template.Forks,
			BecomeEnabled:              template.BecomeEnabled,
			DiffMode:                   template.DiffMode,
			JobType:                    ansible.TemplateJobType(template),
			AskJobTypeOnLaunch:         template.AskJobTypeOnLaunch,
			AskDiffModeOnLaunch:        template.AskDiffModeOnLaunch,
			AskVariablesOnLaunch:       template.AskVariablesOnLaunch,
			AskLimitOnLaunch:           template.AskLimitOnLaunch,
			AskTagsOnLaunch:            template.AskTagsOnLaunch,
			AskSkipTagsOnLaunch:        template.AskSkipTagsOnLaunch,
			AskSourceModeOnLaunch:      template.AskSourceModeOnLaunch,
			PlaybookSourceMode:         launchableSourceMode(&template.Playbook),
			ScheduleEnabled:            template.ScheduleEnabled,
			ScheduleCron:               template.ScheduleCron,
			Enabled:                    !template.Disabled,
			TimeoutSeconds:             template.TimeoutSeconds,
			RunImageID:                 levelrefs.UUIDString(template.RunImageID),
			IdentityBindingID:          levelrefs.UUIDString(template.IdentityBindingID),
			AllowSimultaneous:          template.AllowSimultaneous,
			RetentionDays:              template.RetentionDays,
			JobSliceCount:              template.JobSliceCount,
			AllowCallbacks:             template.AllowCallbacks,
			LaunchOnWebhook:            template.LaunchOnWebhook,
			HostConfigKey:              template.HostConfigKey,
			HasHostConfigKey:           template.HostConfigKey != "",
			CreatedAt:                  jsonapi.FormatTime(template.CreatedAt),
			UpdatedAt:                  jsonapi.FormatTime(template.UpdatedAt),
			LaunchOnInventoryChange:    template.LaunchOnInventoryChange,
			InventoryChangeLaunchError: formatInventoryChangeLaunchError(template),
		},
		Relationships: relationships,
	}
}

// recentTemplateRuns is how many runs a job template resource reports.
const recentTemplateRuns = 8

// templateResources formats job templates with their recent runs. Template and job read grants
// are independent, so a template's runs are shown only to a caller who may read the jobs of its
// project, checked once per project; for anyone else recent-runs is null. Every template's runs
// come from one query. The callback key launches the template, so it is shown only to a caller who
// may change the template, with a token whose scope allows that too.
func (h *PlaybookHandler) templateResources(c *gin.Context, userID uuid.UUID, templates []models.AnsibleJobTemplate) ([]jsonapi.Resource[JobTemplateAttributes], error) {
	readsJobs := make(map[uuid.UUID]bool)
	var visible []uuid.UUID
	for i := range templates {
		project := templates[i].ProjectID
		ok, seen := readsJobs[project]
		if !seen {
			var err error
			if ok, err = h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), userID,
				rbac.ResourceTypeAnsibleJob, "", rbac.PermissionAnsibleJobRead, &project); err != nil {
				return nil, fmt.Errorf("checking job read in project %s: %w", project, err)
			}
			readsJobs[project] = ok
		}
		if ok {
			visible = append(visible, templates[i].ID)
		}
	}
	runs, err := h.jobRepo.RecentTemplateRuns(visible, recentTemplateRuns)
	if err != nil {
		return nil, err
	}
	result := make([]jsonapi.Resource[JobTemplateAttributes], len(templates))
	for i := range templates {
		result[i] = formatJobTemplateResponse(&templates[i])
		if templates[i].HostConfigKey != "" {
			writes, err := h.rbacService.CheckAnsibleResourcePermission(c.Request.Context(), userID,
				rbac.ResourceTypeAnsibleJobTemplate, templates[i].ID.String(), rbac.PermissionAnsibleJobTemplateWrite, &templates[i].ProjectID)
			if err != nil {
				return nil, fmt.Errorf("checking write access to job template %s: %w", templates[i].ID, err)
			}
			if writes {
				project, err := h.projectRepo.GetByID(templates[i].ProjectID)
				if err != nil {
					return nil, fmt.Errorf("reading project %s of job template %s: %w", templates[i].ProjectID, templates[i].ID, err)
				}
				writes = middleware.TokenMayWriteOrg(c, project.OrganizationID)
			}
			if !writes {
				result[i].Attributes.HostConfigKey = ""
			}
		}
		if !readsJobs[templates[i].ProjectID] {
			continue
		}
		list := make([]TemplateRunAttributes, 0, len(runs[templates[i].ID]))
		for _, run := range runs[templates[i].ID] {
			attrs := TemplateRunAttributes{ID: run.ID.String(), Status: run.Status, CreatedAt: jsonapi.FormatTime(run.CreatedAt), JobCount: run.JobCount}
			if run.FinishedAt != nil {
				v := jsonapi.FormatTime(*run.FinishedAt)
				attrs.FinishedAt = &v
			}
			if run.FailedJobID != nil {
				v := run.FailedJobID.String()
				attrs.FailedJobID = &v
			}
			list = append(list, attrs)
		}
		result[i].Attributes.RecentRuns = &list
	}
	return result, nil
}

// writeTemplate answers with one job template and its recent runs.
func (h *PlaybookHandler) writeTemplate(c *gin.Context, userID uuid.UUID, status int, template *models.AnsibleJobTemplate) {
	resources, err := h.templateResources(c, userID, []models.AnsibleJobTemplate{*template})
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the job template's runs")
		return
	}
	jsonapi.WriteDocument(c, status, resources[0])
}

// writeSavedTemplate answers a create or update. The change is already saved, so a failed read of
// the run history or of the caller's job permission must not report it as failed: a client that
// retried a reported create would create the template twice. The response then carries
// recent-runs as null, and the error is logged.
func (h *PlaybookHandler) writeSavedTemplate(c *gin.Context, userID uuid.UUID, status int, template *models.AnsibleJobTemplate) {
	resources, err := h.templateResources(c, userID, []models.AnsibleJobTemplate{*template})
	if err != nil {
		logger.Warnf("job template %s saved; reading its recent runs for the response: %v", template.ID, err)
		jsonapi.WriteDocument(c, status, formatJobTemplateResponse(template))
		return
	}
	jsonapi.WriteDocument(c, status, resources[0])
}

func normalizePlaybookPath(path string) (string, error) {
	relative, err := executor.RepositoryPath(path)
	if err != nil || strings.ContainsRune(path, 0) {
		return "", errors.New("playbook path must name a file inside the repository")
	}
	return relative, nil
}
