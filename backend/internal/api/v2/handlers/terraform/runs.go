// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/pagination"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/logarchive"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	tfservice "github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/services/logparser"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/tofu"
	"gorm.io/gorm"
)

type RunHandlerV2 struct {
	runRepo           *repository.RunRepository
	workspaceRepo     *repository.WorkspaceRepository
	orgRepo           *repository.OrganizationRepository
	authService       *auth.Service
	storageClient     storage.Client
	configVersionRepo *repository.ConfigurationVersionRepository
	vcsConnectionRepo *repository.VCSConnectionRepository
	vcsRegistry       *vcs.ProviderRegistry     // Multi-provider VCS support
	logBufferService  *logbuffer.RedisLogBuffer // Optional: nil if Redis not available
	guardedApplies    bool
	phaseStateRepo    *repository.RunPhaseStateRepository
	rbacService       *rbac.Service
	stateVersionRepo  *repository.StateVersionRepository
	stateOutputRepo   *repository.StateVersionOutputRepository
	stateService      *state.Service
	cryptoSvc         *crypto.CryptoService // opens the private plan artifact, encrypted at rest; nil = disabled
	taskStageRepo     *repository.TaskStageRepository
	taskResultRepo    *repository.TaskResultRepository
	taskPlanRepo      *repository.RunTaskRepository
	// orgResolver answers the org wall's membership questions for POST /runs, whose
	// target org arrives in the request body and so is invisible to the wall (#806).
	orgResolver middleware.OrgResolver
	// preparations reads the preparation a run's configuration version has; nil reads none.
	preparations *repository.PreparationRepository
}

func NewRunHandlerV2(
	runRepo *repository.RunRepository,
	workspaceRepo *repository.WorkspaceRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	storageClient storage.Client,
	configVersionRepo *repository.ConfigurationVersionRepository,
	vcsConnectionRepo *repository.VCSConnectionRepository,
	vcsRegistry *vcs.ProviderRegistry,
	logBufferService *logbuffer.RedisLogBuffer,
	phaseStateRepo *repository.RunPhaseStateRepository,
	rbacService *rbac.Service,
	stateVersionRepo *repository.StateVersionRepository,
	stateOutputRepo *repository.StateVersionOutputRepository,
	cryptoSvc *crypto.CryptoService,
	taskStageRepo *repository.TaskStageRepository,
	taskResultRepo *repository.TaskResultRepository,
	orgResolver middleware.OrgResolver,
) *RunHandlerV2 {
	return &RunHandlerV2{
		runRepo:           runRepo,
		workspaceRepo:     workspaceRepo,
		orgRepo:           orgRepo,
		authService:       authService,
		storageClient:     storageClient,
		configVersionRepo: configVersionRepo,
		vcsConnectionRepo: vcsConnectionRepo,
		vcsRegistry:       vcsRegistry,
		logBufferService:  logBufferService,
		phaseStateRepo:    phaseStateRepo,
		rbacService:       rbacService,
		stateVersionRepo:  stateVersionRepo,
		stateOutputRepo:   stateOutputRepo,
		cryptoSvc:         cryptoSvc,
		taskStageRepo:     taskStageRepo,
		taskResultRepo:    taskResultRepo,
		orgResolver:       orgResolver,
	}
}

// SetGuardedApplies selects the log stream used when mutation admission is installed.
func (h *RunHandlerV2) SetGuardedApplies(enabled bool) { h.guardedApplies = enabled }

// runListMeta is the workspace run list's meta: the page, and the optional run-create attributes
// this API honours, so the UI can tell it from an older API that accepts a document carrying them
// and ignores them.
type runListMeta struct {
	jsonapi.PaginationMeta
	RunCreateAttributes []string `json:"run-create-attributes"`
}

// runCreateOptionalAttributes are the optional create attributes the run list meta advertises.
var runCreateOptionalAttributes = []string{"allow-empty-apply", "target-addrs", "replace-addrs", "refresh", "refresh-only", "variables"}

// runsType is the JSON:API resource type a run-create document must carry.
const runsType = "runs"

// RunCreateAttributes holds the go-tfe RunCreateOptions attributes this endpoint acts on. The
// attributes of UnsupportedRunOptions are read only to refuse the run. Unknown attributes are
// ignored, as on Terraform Enterprise.
type RunCreateAttributes struct {
	IsDestroy    *bool         `json:"is-destroy,omitempty"`
	Message      string        `json:"message,omitempty"`
	AutoApply    *bool         `json:"auto-apply,omitempty"`
	PlanOnly     *bool         `json:"plan-only,omitempty"`
	TargetAddrs  []string      `json:"target-addrs,omitempty"`
	ReplaceAddrs []string      `json:"replace-addrs,omitempty"`
	RefreshOnly  *bool         `json:"refresh-only,omitempty"`
	Refresh      *bool         `json:"refresh,omitempty"`
	Variables    []RunVariable `json:"variables,omitempty"`
	UnsupportedRunOptions
	// AllowEmptyApply is TFE's `allow-empty-apply`: a plan with no changes still applies (#1076).
	AllowEmptyApply *bool `json:"allow-empty-apply,omitempty"`
}

// RunVariable holds an HCL expression to use for this run alone.
type RunVariable struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func (attrs *RunCreateAttributes) carriesRunOptions() bool {
	return len(attrs.TargetAddrs) > 0 || len(attrs.ReplaceAddrs) > 0 ||
		(attrs.RefreshOnly != nil && *attrs.RefreshOnly) ||
		(attrs.Refresh != nil && !*attrs.Refresh) || len(attrs.Variables) > 0
}

// validateRunOptions normalizes addresses, refusing invalid options without quoting any input.
func (attrs *RunCreateAttributes) validateRunOptions() string {
	for _, list := range []struct {
		name        string
		addresses   []string
		replacement bool
	}{
		{"target-addrs", attrs.TargetAddrs, false},
		{"replace-addrs", attrs.ReplaceAddrs, true},
	} {
		if len(list.addresses) > 500 {
			return list.name + " must contain at most 500 addresses."
		}
		seen := make(map[string]bool, len(list.addresses))
		for i, raw := range list.addresses {
			addr := strings.TrimSpace(raw)
			if !tofu.ValidRunAddress(addr, list.replacement) {
				return list.name + " must contain valid addresses of at most 1,024 bytes each."
			}
			if seen[addr] {
				return list.name + " must not contain duplicate addresses."
			}
			seen[addr] = true
			list.addresses[i] = addr
		}
	}

	destroy := attrs.IsDestroy != nil && *attrs.IsDestroy
	if destroy && len(attrs.ReplaceAddrs) != 0 {
		return "replace-addrs cannot be used with is-destroy."
	}
	if attrs.RefreshOnly != nil && *attrs.RefreshOnly && (destroy || attrs.Refresh != nil && !*attrs.Refresh) {
		return "refresh-only cannot be used with is-destroy or with refresh set to false."
	}

	if len(attrs.Variables) > 500 {
		return "variables must contain at most 500 entries."
	}
	seen := make(map[string]bool, len(attrs.Variables))
	total := 0
	for _, v := range attrs.Variables {
		total += len(v.Key) + len(v.Value)
		if tofu.CheckVariableName(v.Key) != nil {
			return "variables must have valid Terraform variable keys."
		}
		if seen[v.Key] {
			return "variables must not contain duplicate keys."
		}
		seen[v.Key] = true
	}
	if total > 1<<20 {
		return "variables must contain at most 1 MiB of keys and values."
	}
	for _, v := range attrs.Variables {
		if err := tofu.CheckRunExpression(v.Value); err != nil {
			return "Invalid variables attribute: " + err.Error() + "."
		}
	}
	return ""
}

// CreateRunRequestV2 is the JSON:API document go-tfe marshals for RunCreateOptions. `data` is
// the only top-level member and it is required.
//
// The relationship data members are structs, not pointers, on purpose: go-tfe marshals a nil
// configuration version as `"configuration-version": {"data": null}`, and a null decoded into a
// struct leaves it zero, so "no configuration version" and "an absent relationship" read the same.
type CreateRunRequestV2 struct {
	Data *struct {
		Type          string              `json:"type"`
		Attributes    RunCreateAttributes `json:"attributes"`
		Relationships struct {
			Workspace struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"workspace"`
			ConfigurationVersion struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"configuration-version"`
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

// retiredRunKeys are the four top-level members this endpoint used to accept beside `data`.
//
// They are rejected rather than ignored, which is the one place the endpoint is stricter than
// Terraform Enterprise (TFE ignores unknown members). The reason is the hybrid body: a caller
// that still sends `operation` beside a valid document relied on it to choose between an
// applyable and a speculative run, and dropping it silently would change what the run does. A
// 400 that names the keys is the better failure.
//
// The members are json.RawMessage so that presence is what is detected, whatever the value:
// `"operation": null` is still a caller on the old shape.
type retiredRunKeys struct {
	WorkspaceID            json.RawMessage `json:"workspace_id"`
	ConfigurationVersionID json.RawMessage `json:"configuration_version_id"`
	Operation              json.RawMessage `json:"operation"`
	AutoApplyAfterPlan     json.RawMessage `json:"auto_apply_after_plan"`
}

func (k *retiredRunKeys) present() bool {
	return k.WorkspaceID != nil || k.ConfigurationVersionID != nil || k.Operation != nil || k.AutoApplyAfterPlan != nil
}

// noUsableConfigurationVersionDetail is what a run that names no configuration version answers on
// a workspace without VCS that has none a run can use (see Create).
const noUsableConfigurationVersionDetail = "The workspace has no configuration version a run can use. " +
	"Upload a configuration version, or name one in the run's configuration-version relationship."

// destroyPlansNotAllowedDetail is what a destroy run answers on a workspace whose
// allow-destroy-plan setting is off (see Create).
const destroyPlansNotAllowedDetail = "Destroy plans are not allowed on this workspace: its allow-destroy-plan " +
	"setting is off. Turn the setting on to queue a destroy run."

// destroyPlanOnlyDetail is what a run asking for both is-destroy and plan-only answers (see Create).
const destroyPlanOnlyDetail = "A destroy run cannot be plan-only yet: queue the destroy without plan-only " +
	"and with auto-apply false, then discard it after the plan instead of confirming it."

const retiredRunKeysDetail = "top-level fields are not accepted: workspace_id, configuration_version_id, " +
	"operation, auto_apply_after_plan; use data.attributes and data.relationships"

// decodeCreateRunRequest reads the run-create body and checks its shape, before anything is
// looked up. On a rejection it writes the 400 itself and returns false.
//
// The body is read once and decoded twice from the same bytes: once for the retired keys and
// once into the request. Order matters for the caller on the old shape, who gets the most
// specific message available: retired keys first (even beside a valid document), then a missing
// `data`, then `data.type`, then the workspace relationship.
func decodeCreateRunRequest(c *gin.Context) (*CreateRunRequestV2, bool) {
	raw, err := c.GetRawData()
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			jsonapi.WriteBodyTooLarge(c)
			return nil, false
		}
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "request body could not be read")
		return nil, false
	}

	var retired retiredRunKeys
	if err := json.Unmarshal(raw, &retired); err != nil {
		// Empty, malformed, or not a JSON object: not a document of any kind.
		jsonapi.WriteDocumentRequired(c, runsType)
		return nil, false
	}
	if retired.present() {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, retiredRunKeysDetail)
		return nil, false
	}

	var req CreateRunRequestV2
	if err := binding.JSON.BindBody(raw, &req); err != nil {
		if req.Data == nil {
			jsonapi.WriteDocumentRequired(c, runsType)
			return nil, false
		}
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return nil, false
	}
	if req.Data.Type != runsType {
		jsonapi.WriteWrongType(c, runsType, req.Data.Type)
		return nil, false
	}
	if req.Data.Relationships.Workspace.Data.ID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, "a workspace relationship is required")
		return nil, false
	}
	return &req, true
}

// resolveRunOperation maps the go-tfe intent attributes to a run operation.
//
// Precedence: is-destroy wins, then a speculative plan-only; everything else is a plan-and-apply
// run. That default is Terraform Enterprise's: a run created with only a workspace is applyable,
// and speculative runs opt in with plan-only.
func resolveRunOperation(attrs *RunCreateAttributes) models.RunOperation {
	switch {
	case attrs.IsDestroy != nil && *attrs.IsDestroy:
		return models.RunOperationDestroy
	case attrs.PlanOnly != nil && *attrs.PlanOnly:
		return models.RunOperationPlanOnly
	default:
		return models.RunOperationPlanAndApply
	}
}

// runAutoApply is whether the run applies after its plan without a manual confirmation: the
// `auto-apply` the request sends, true or false, and otherwise the workspace's auto-apply setting.
// The TFE runs API documents the attribute as "Defaults to the Auto Apply workspace setting".
func runAutoApply(attrs *RunCreateAttributes, workspaceAutoApply bool) bool {
	if attrs.AutoApply != nil {
		return *attrs.AutoApply
	}
	return workspaceAutoApply
}

// checkForceRunPermission checks the additional right needed for a force action after Apply.
func (h *RunHandlerV2) checkForceRunPermission(ctx context.Context, userID uuid.UUID, workspace *models.Workspace, action string) (bool, error) {
	switch action {
	case "force-cancel":
		return h.rbacService.CheckWorkspaceAdminPermission(ctx, userID, workspace.ID, workspace.ProjectID)
	case "force-execute":
		return h.rbacService.CheckWorkspacePermission(ctx, userID, workspace.ID, rbac.PermissionWorkspaceWrite, workspace.ProjectID)
	default:
		return false, fmt.Errorf("checking permission for unknown force action %q", action)
	}
}

const queuePlanRefusal = "You need permission to queue plans in this workspace."

func runPermissionRefusal(ctx context.Context, detail string) string {
	if rbac.IsOrganizationToken(ctx) {
		return detail + " An organization token cannot queue or act on runs; use a team token."
	}
	return detail
}

// runPermissionsKey is the gin context key of the request's run permissions, by workspace.
const runPermissionsKey = "run_permissions_by_workspace"

// runPermissions is what the caller may do to runs of the run's workspace: TFE's run
// `permissions`, which describe the caller's rights whatever the run's status (the run's
// `actions` say what its status accepts). All actions require Apply, with an additional
// permission for either force action. A list of a workspace's runs checks once per request.
func (h *RunHandlerV2) runPermissions(c *gin.Context, run *models.Run) RunPermissions {
	if c == nil || h.rbacService == nil || h.workspaceRepo == nil {
		return RunPermissions{}
	}
	cache, _ := c.Get(runPermissionsKey)
	byWorkspace, ok := cache.(map[string]RunPermissions)
	if !ok {
		byWorkspace = map[string]RunPermissions{}
		c.Set(runPermissionsKey, byWorkspace)
	}
	if p, ok := byWorkspace[run.WorkspaceID]; ok {
		return p
	}
	var p RunPermissions
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return p
	}
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		return p
	}
	// Every run action is a write, which the org wall refuses a token whose scope caps it at read.
	if !middleware.TokenMayWriteOrg(c, workspace.Project.OrganizationID) {
		byWorkspace[run.WorkspaceID] = p
		return p
	}
	ctx := c.Request.Context()
	if mayApply, err := h.rbacService.CheckRunPermission(ctx, user.ID, workspace.ID, workspace.ProjectID, "apply"); err == nil && mayApply {
		p.CanApply, p.CanCancel, p.CanDiscard = true, true, true
		mayForceCancel, err := h.checkForceRunPermission(ctx, user.ID, workspace, "force-cancel")
		p.CanForceCancel = err == nil && mayForceCancel
		mayForceExecute, err := h.checkForceRunPermission(ctx, user.ID, workspace, "force-execute")
		p.CanForceExecute = err == nil && mayForceExecute
	}
	byWorkspace[run.WorkspaceID] = p
	return p
}

// runCollection is runResource for a list of runs. A list loads its runs without their plan
// documents, so each run's has-changes comes from PostgreSQL (PlanIndicatesChangesByID) through
// the same runReportsChanges gate hasChanges applies, as the workspace list does (#808).
func (h *RunHandlerV2) runCollection(c *gin.Context, runs []models.Run) ([]jsonapi.Resource[RunAttributes], error) {
	ids := make([]string, len(runs))
	var changeIDs []string
	for i := range runs {
		run := &runs[i]
		ids[i] = run.ID
		if runReportsChanges(run.Operation, run.Status) {
			changeIDs = append(changeIDs, run.ID)
		}
	}
	stageIDs, err := h.taskStageRepo.WithContext(c.Request.Context()).IDsByRuns(ids)
	if err != nil {
		return nil, err
	}
	changes, err := h.runRepo.WithContext(c.Request.Context()).PlanIndicatesChangesByID(changeIDs)
	if err != nil {
		return nil, err
	}
	// The same connection can appear in the history of several projects with different scopes.
	type projectConnection struct{ connection, project uuid.UUID }
	connections := make(map[projectConnection]*models.VCSConnection)
	projects := make(map[string]uuid.UUID)
	sourceConnection := func(ctx context.Context, version *models.ConfigurationVersion) *models.VCSConnection {
		if h.vcsConnectionRepo == nil || h.workspaceRepo == nil {
			return nil
		}
		projectID, seen := projects[version.WorkspaceID]
		if !seen {
			if workspace, err := h.workspaceRepo.WithContext(ctx).GetByID(version.WorkspaceID); err == nil {
				projectID = workspace.ProjectID
			}
			projects[version.WorkspaceID] = projectID
		}
		key := projectConnection{*version.VCSConnectionID, projectID}
		connection, seen := connections[key]
		if !seen {
			connection, _ = h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).VCSConnectionForProject(key.connection, key.project)
			connections[key] = connection
		}
		return connection
	}
	out := make([]jsonapi.Resource[RunAttributes], len(runs))
	fullPlan := make(map[string]bool)
	for i := range runs {
		run := &runs[i]
		if run.Workspace.ProjectID != uuid.Nil {
			projects[run.WorkspaceID] = run.Workspace.ProjectID
		}
		out[i] = formatRunResponse(run, c, h.configVersionRepo, sourceConnection, runTaskStageRelationship(stageIDs[run.ID]))
		attrs := &out[i].Attributes
		if privateError := hasPrivateRunError(run); attrs.AddressesRedacted || privateError {
			exact, checked := fullPlan[run.WorkspaceID]
			if !checked {
				exact = h.canReadRunOutput(c, run)
				fullPlan[run.WorkspaceID] = exact
			}
			if exact {
				exactRunAddresses(attrs, run)
				if privateError {
					attrs.ErrorMessage = run.ErrorMessage
				}
			}
		}
		out[i].Attributes.Permissions = h.runPermissions(c, &runs[i])
		out[i].Attributes.HasChanges = changes[run.ID]
	}
	return out, nil
}

// runResource is the run resource as the caller sees it: formatRunResponse with the caller's
// permissions.
func (h *RunHandlerV2) runResource(c *gin.Context, run *models.Run, taskStages *jsonapi.ManyRelationship) jsonapi.Resource[RunAttributes] {
	res := formatRunResponse(run, c, h.configVersionRepo, h.runSourceConnection, taskStages)
	res.Attributes.Permissions = h.runPermissions(c, run)
	if privateError := hasPrivateRunError(run); (res.Attributes.AddressesRedacted || privateError) && h.canReadRunOutput(c, run) {
		exactRunAddresses(&res.Attributes, run)
		if privateError {
			res.Attributes.ErrorMessage = run.ErrorMessage
		}
	}
	forceable, err := h.runRepo.HoldCanBeForced(run)
	if err != nil {
		logger.Warnf("Reading whether the cancel of run %s can be forced: %v", run.ID, err)
	}
	res.Attributes.Actions.IsForceCancelable = forceable
	return res
}

func runTaskStageRelationship(ids []string) *jsonapi.ManyRelationship {
	data := make([]jsonapi.ResourceID, 0, len(ids))
	for _, id := range ids {
		data = append(data, jsonapi.ResourceID{ID: id, Type: "task-stages"})
	}
	return &jsonapi.ManyRelationship{Data: data}
}

func hasPrivateRunError(run *models.Run) bool {
	return ProtectedPlanDeliveryEnabled() && run.ErrorMessage != "" && serverRunError(run) == ""
}

func exactRunAddresses(attrs *RunAttributes, run *models.Run) {
	attrs.TargetAddrs = run.TargetAddrs
	attrs.ReplaceAddrs = run.ReplaceAddrs
	attrs.AddressesRedacted = false
}

func publicRunAddresses(addrs []string) ([]string, bool) {
	if len(addrs) == 0 {
		return nil, false
	}
	projected := make([]string, len(addrs))
	redacted := false
	for i, addr := range addrs {
		projected[i] = tofu.PublicResourceAddress(addr)
		redacted = redacted || projected[i] != addr
	}
	return projected, redacted
}

// runVariableKeyList keeps the variables field present on a run detail with an empty list when
// the run has no inputs. Lists and includes leave the field unset.
func runVariableKeyList(keys []string) *[]RunVariable {
	inputs := make([]RunVariable, 0, len(keys))
	for _, key := range keys {
		inputs = append(inputs, RunVariable{Key: key})
	}
	return &inputs
}

// runSourceConnection resolves the recorded connection in the run workspace's project.
func (h *RunHandlerV2) runSourceConnection(ctx context.Context, version *models.ConfigurationVersion) *models.VCSConnection {
	if h.vcsConnectionRepo == nil || h.workspaceRepo == nil {
		return nil
	}
	workspace, err := h.workspaceRepo.GetByID(version.WorkspaceID)
	if err != nil {
		return nil
	}
	connection, err := h.vcsConnectionRepo.OrganizationScope().WithContext(ctx).
		VCSConnectionForProject(*version.VCSConnectionID, workspace.ProjectID)
	if err != nil {
		return nil
	}
	return connection
}

// speculativeConfigurationApplyDetail is the 422 detail for a run that could apply but names a
// speculative configuration version.
const speculativeConfigurationApplyDetail = "A speculative configuration version can only be used for a plan-only run, which cannot be applied."

// speculativeRunOperation applies TFE's default for `plan-only`, which is "from configuration
// version": a run of a speculative configuration version (the one `terraform plan` uploads) is a
// speculative plan-only run unless the caller said otherwise. A destroy keeps its operation so it
// plans a destroy, and RunRepository.LifecycleOperation finishes it as a plan-only run. It
// returns the operation and whether the run has an apply phase by its operation.
func speculativeRunOperation(op models.RunOperation, attrs *RunCreateAttributes, cv *models.ConfigurationVersion) (models.RunOperation, bool) {
	if cv != nil && cv.Speculative && attrs.PlanOnly == nil && op == models.RunOperationPlanAndApply {
		op = models.RunOperationPlanOnly
	}
	return op, op != models.RunOperationPlanOnly
}

// runCreateSource is the source of a run the caller queues through this API: `tfe-ui` for a
// browser session and `tfe-api` for any other caller, whether or not it names a configuration
// version. TFE keeps `tfe-configuration-version` for a run a VCS provider triggered.
func runCreateSource(c *gin.Context) string {
	if authMethod, exists := c.Get("auth_method"); exists && authMethod == "session" {
		return models.RunSourceUI
	}
	return models.RunSourceAPI
}

// formatRunResponse formats a run in TFE-compatible JSON:API format
// Based on TFE API spec: https://developer.hashicorp.com/terraform/enterprise/api-docs/run
// c is optional.
// The status, actions, status-timestamps and the plan and apply relationships follow the TFE run
// lifecycle (run_lifecycle.go). permissions is left for the caller, who knows who is asking:
// RunHandlerV2.runResource fills it.
func formatRunResponse(run *models.Run, c *gin.Context, configVersionRepo *repository.ConfigurationVersionRepository, sourceConnection func(context.Context, *models.ConfigurationVersion) *models.VCSConnection, taskStages *jsonapi.ManyRelationship) jsonapi.Resource[RunAttributes] {
	// The run's source is stored when it is queued (models.RunSourceOf).
	runSource := models.RunSourceOf(run)
	var configVersion *models.ConfigurationVersion
	if run.ConfigurationVersionID != nil && configVersionRepo != nil {
		// The configuration version's details are loaded within the run's workspace, so a run row
		// that names another workspace's configuration version renders none of them.
		var err error
		configVersion, err = configVersionRepo.GetByIDForWorkspace(*run.ConfigurationVersionID, run.WorkspaceID)
		if err != nil {
			configVersion = nil // Ignore error, will use defaults
		}
	}

	var canceledAt *string
	if runCanceled(run.Status) && run.CompletedAt != nil {
		at := jsonapi.FormatTime(*run.CompletedAt)
		canceledAt = &at
	}

	// A plan-only run is speculative: it cannot be applied. So is a run on a speculative
	// configuration version, whatever its stored operation (repository.LifecycleOperation).
	speculative := run.Operation == models.RunOperationPlanOnly || (configVersion != nil && configVersion.Speculative)
	actions := runActions(run)
	if speculative {
		actions.IsConfirmable = false
	}

	attributes := RunAttributes{
		Status:          string(run.Status),
		StatusDetail:    run.StatusDetail,
		PlanExpiresAt:   jsonapi.FormatTimePtr(run.PlanExpiresAt),
		Operation:       string(run.Operation),
		IsDestroy:       run.Operation == models.RunOperationDestroy,
		PlanOnly:        speculative,
		Message:         run.Message,
		AutoApply:       run.AutoApply,
		AllowEmptyApply: run.AllowEmptyApply,
		Refresh:         !run.SkipRefresh,
		RefreshOnly:     run.RefreshOnly,
		CanceledAt:      canceledAt,
		Source:          runSource, // "tfe-api", "tfe-ui", "tfe-configuration-version" - TFE's only three
		CreatedAt:       jsonapi.FormatTime(run.CreatedAt),
		UpdatedAt:       jsonapi.FormatTime(run.UpdatedAt),
		// The Terraform CLI reads the status-timestamps to recognise completion.
		StatusTimestamps: runStatusTimestamps(run),
		HasChanges:       hasChanges(run),
		Actions:          actions,
	}
	targets, targetsRedacted := publicRunAddresses(run.TargetAddrs)
	replacements, replacementsRedacted := publicRunAddresses(run.ReplaceAddrs)
	attributes.TargetAddrs, attributes.ReplaceAddrs = targets, replacements
	attributes.AddressesRedacted = targetsRedacted || replacementsRedacted
	if run.EngineVersion != "" {
		attributes.EngineVersion = &run.EngineVersion
	}

	// Configuration-version context for the frontend's "Triggered via CLI/UI/VCS" display.
	if configVersion != nil {
		attributes.ConfigurationVersionSource = configVersion.Source // "tfe-vcs", "tfe-cli", "tfe-ui", "tfe-api"
		attributes.CommitHash = configVersion.CommitHash
		attributes.Committer = configVersion.Committer
		if configVersion.PRNumber > 0 {
			attributes.PRNumber = configVersion.PRNumber
		}
		attributes.SourceBranch = configVersion.SourceBranch
		attributes.SourceRepository = configVersion.VCSRepository
		if c != nil && sourceConnection != nil && configVersion.VCSRepository != "" && configVersion.VCSConnectionID != nil {
			if connection := sourceConnection(c.Request.Context(), configVersion); connection != nil {
				attributes.SourceVCSProvider = string(connection.Provider)
				attributes.SourceVCSAccountName = connection.AccountName
			}
		}
	}

	if run.StartedAt != nil {
		attributes.StartedAt = jsonapi.FormatTime(*run.StartedAt)
	}
	if run.CompletedAt != nil {
		attributes.CompletedAt = jsonapi.FormatTime(*run.CompletedAt)
	}
	attributes.ErrorMessage = run.ErrorMessage
	// Protected plan delivery hides an executor's error, which can carry private diagnostics.
	if reason := serverRunError(run); reason != "" {
		attributes.ErrorMessage = reason
	} else if ProtectedPlanDeliveryEnabled() {
		attributes.ErrorMessage = ""
		if run.Status == models.RunStatusErrored {
			attributes.ErrorMessage = runtask.PrivateDiagnosticsNotice
		}
	}

	// Self-hosted runner info
	if run.AgentPoolID != nil {
		attributes.AgentPoolID = run.AgentPoolID.String()
		if run.AgentPool != nil {
			attributes.AgentPoolName = run.AgentPool.Name
		}
	}
	if run.RunnerID != nil {
		attributes.RunnerID = run.RunnerID.String()
		if run.Runner != nil {
			attributes.RunnerName = run.Runner.Name
		}
	}

	// TFE-compatible: plan output is NOT included here; the frontend fetches /runs/:id/plan.

	// Every TFE run has a plan and an apply, whatever its operation: the apply of a run that will
	// never apply is reported unreachable. The Terraform CLI reads the apply relationship to stream
	// a destroy's apply logs. Plan and apply ids equal the run id by design.
	plan := jsonapi.ToOne(run.ID, "plans")
	apply := jsonapi.ToOne(run.ID, "applies")
	relationships := RunRelationships{
		TaskStages: taskStages,
		Workspace:  jsonapi.ToOne(run.WorkspaceID, "workspaces"),
		Plan:       &plan,
		Apply:      &apply,
	}
	if run.ConfigurationVersionID != nil {
		r := jsonapi.ToOne(*run.ConfigurationVersionID, "configuration-versions")
		relationships.ConfigurationVersion = &r
	}

	return jsonapi.Resource[RunAttributes]{
		ID:            run.ID,
		Type:          "runs",
		Attributes:    attributes,
		Relationships: relationships,
	}
}

// runStatusesAfterPlan are the statuses a run can hold once its plan has finished. A run's
// has-changes is its plan's, as in TFE, so it keeps answering through confirmation, the task
// stages and the apply, and after the run is applied, planned and finished, errored, canceled or
// discarded. Before the plan finishes there is no plan to answer from.
var runStatusesAfterPlan = map[models.RunStatus]bool{
	models.RunStatusPlanned:            true,
	models.RunStatusPlannedAndFinished: true,
	models.RunStatusPostPlanRunning:    true,
	models.RunStatusPostPlanCompleted:  true,
	models.RunStatusPreApplyRunning:    true,
	models.RunStatusPreApplyCompleted:  true,
	models.RunStatusApplying:           true,
	models.RunStatusPostApplyRunning:   true,
	models.RunStatusPostApplyCompleted: true,
	models.RunStatusApplied:            true,
	models.RunStatusErrored:            true,
	models.RunStatusCancelled:          true,
	models.RunStatusForceCanceled:      true,
	models.RunStatusDiscarded:          true,
}

// runReportsChanges reports whether a run's operation and status are ones for which a
// has-changes answer is meaningful at all: a plan-producing operation whose plan has finished.
//
// go-tfe clients (tfe_workspace_run) read has-changes once, at the plan's terminal status, to
// decide whether to confirm the apply: false makes the provider wait for planned_and_finished,
// so a run with changes that reads false hangs it. That is why destroy runs are included, and
// why post_plan_completed is: it is the plan's terminal status when a post-plan task stage
// exists. A run whose plan has no changes reads false in every status, because the plan
// document decides the answer.
//
// Shared by hasChanges, which reads the plan document in Go, and by the workspace list,
// which gets the document half evaluated in PostgreSQL (#808). One definition so the two
// cannot answer differently for the same run.
func runReportsChanges(op models.RunOperation, status models.RunStatus) bool {
	if op != models.RunOperationPlanOnly && op != models.RunOperationPlanAndApply && op != models.RunOperationDestroy {
		return false
	}
	return runStatusesAfterPlan[status]
}

// hasChanges is the run's has-changes attribute: a run that reports changes (runReportsChanges)
// whose plan indicates one (models.PlanOutput.IndicatesChanges, the predicate the database
// evaluates for the run lists).
func hasChanges(run *models.Run) bool {
	return runReportsChanges(run.Operation, run.Status) && run.PlanOutput.IndicatesChanges()
}

// Create creates a new run (TFE-compatible)
// POST /api/v2/runs
func (h *RunHandlerV2) Create(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	req, ok := decodeCreateRunRequest(c)
	if !ok {
		return
	}

	h.createRun(c, req, user.ID, true)
}

func (h *RunHandlerV2) createRun(c *gin.Context, req *CreateRunRequestV2, userID uuid.UUID, retryMove bool) {
	// The workspace and the optional configuration version come from their relationships only.
	// go-tfe marshals a nil configuration version as {"data": null}, which reads as "none".
	workspaceID := req.Data.Relationships.Workspace.Data.ID
	var configVersionID *string
	if req.Data.Relationships.ConfigurationVersion.Data.ID != "" {
		configVersionID = &req.Data.Relationships.ConfigurationVersion.Data.ID
	}

	// Resolve the run's operation from go-tfe's attributes alone (see resolveRunOperation).
	operation := resolveRunOperation(&req.Data.Attributes)
	// AutoApplyAfterPlan is the stored "this run has an apply phase" marker, not an instruction to
	// apply: the agent finalize path (runner_agent.go) only considers auto-apply for a run that
	// carries it. Every plan-and-apply and destroy run created here is applyable, so every one of
	// them carries it, whatever the caller sent; whether the run then applies without
	// confirmation is decided by AutoApply (see runAutoApply below).
	applyable := operation != models.RunOperationPlanOnly

	// Verify workspace exists and get it
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	// Token-side authorization (#806). This route is org-wall-agnostic because the
	// workspace arrives in the body, so the wall resolved no org and enforced nothing -
	// neither the token's org binding nor its scope. The RBAC checks below authorize the
	// key's OWNER, not the key, so without this an org-A-bound token creates runs in any
	// org-B workspace its owner can reach. Must run before the RBAC checks, and must not
	// fall through to them on failure.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(r middleware.OrgResolver) (uuid.UUID, error) {
		return r.ByWorkspaceID(workspaceID)
	}) {
		return
	}

	ctx := c.Request.Context()
	canPlan, err := h.rbacService.CheckRunPermission(ctx, userID, workspaceID, workspace.ProjectID, "plan")
	if err != nil {
		apierror.Internal(c, "Checking permission to queue plans", err)
		return
	}
	if !canPlan {
		apierror.RefuseInProject(c, h.rbacService, userID, workspace.ProjectID, runPermissionRefusal(ctx, queuePlanRefusal), "Workspace not found")
		return
	}

	// A locked workspace still takes new runs, as in TFE. A run that writes state stays pending until
	// the workspace is unlocked; a plan-only run ignores the lock (#1450). The wait is enforced where
	// runs are offered and claimed, so it covers the runs webhooks and run triggers create too.

	// After the authorization checks, like the destroy check below, so a caller who may not
	// create runs here still gets the 404, 403 or 409 it always got.
	attrs := &req.Data.Attributes
	if detail := unsupportedRunOptionsDetail(attrs); detail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
		return
	}
	if len(attrs.Variables) > 0 {
		canWrite, err := h.rbacService.CheckVariablePermission(c.Request.Context(), userID, workspaceID, workspace.ProjectID, "write")
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if !canWrite {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Setting run variables requires permission to write workspace variables.")
			return
		}
	}
	if detail := attrs.validateRunOptions(); detail != "" {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", detail)
		return
	}
	var sealedVariables []models.RunVariable
	for _, v := range attrs.Variables {
		sealed, err := repository.SealRunVariable(h.cryptoSvc, v.Key, v.Value)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		sealedVariables = append(sealedVariables, sealed)
	}

	// The workspace's allow-destroy-plan setting says whether destroy plans can be queued on it
	// (TFE's `allow-destroy-plan` workspace attribute, default true). It is enforced here and
	// only here: this handler is the single place a destroy run is created.
	//
	// The position is deliberate. It comes after the workspace lookup, the token's organization
	// binding and the RBAC checks, so a caller who may not create runs here still gets the 404 or
	// 403 it always got and learns nothing about the setting. It keys on the resolved operation, not
	// on the `is-destroy` attribute, so it follows whatever resolveRunOperation decides is a destroy.
	//
	// No primary source states the status or body Terraform Enterprise answers with. The 422 and
	// its wording are ours: 422 is what this API uses for a well-formed request that a resource's
	// own rule refuses.
	if operation == models.RunOperationDestroy && !workspace.AllowDestroyPlan {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", destroyPlansNotAllowedDetail)
		return
	}

	// resolveRunOperation gives is-destroy precedence. Refuse an explicit plan-only true so the
	// destroy never applies when the request asked for a preview. A destroy of a speculative
	// configuration can omit plan-only, as checked below after reading the version.
	if req.Data.Attributes.IsDestroy != nil && *req.Data.Attributes.IsDestroy &&
		req.Data.Attributes.PlanOnly != nil && *req.Data.Attributes.PlanOnly {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", destroyPlanOnlyDetail)
		return
	}

	// A configuration version the request names must belong to the run's workspace: a runner
	// later downloads its uploaded code by identifier and plans it in this workspace. One that
	// belongs to another workspace is answered exactly like one that does not exist, so the
	// answer does not confirm that the identifier is real.
	//
	// The position is deliberate, as for the destroy check above: after the workspace lookup, the
	// token's organization binding and the RBAC checks, so a caller who may not create runs here
	// learns nothing about configuration versions.
	//
	// Terraform Enterprise documents 404 for "organization or workspace not found, or user
	// unauthorized" on this endpoint and says nothing of a configuration version the workspace
	// does not have. The 404 follows that documented not-found answer and the one the workspace
	// relationship of this same document gets; the wording is ours.
	speculative := false
	if configVersionID != nil {
		cv, err := h.configVersionRepo.GetByIDForWorkspace(*configVersionID, workspaceID)
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Configuration version not found")
				return
			}
			apierror.Internal(c, "Failed to check the configuration version", err)
			return
		}
		speculative = cv.Speculative
		operation, applyable = speculativeRunOperation(operation, &req.Data.Attributes, cv)
		// A speculative configuration version "may only be used to create runs which are
		// speculative, that is, can neither be confirmed nor applied" (TFE configuration versions
		// API, #1227). A run that left plan-only unset already took plan-only from the version
		// above; one that asked for plan-only false explicitly, a destroy included, is refused
		// with 422, TFE's answer for a body it cannot accept. A destroy that leaves plan-only
		// unset is not refused: `terraform plan -destroy` sends one, TFE makes it a speculative
		// destroy plan, and the owner chose that over a refusal (run lifecycle audit, open
		// question 3; specified with #1078). It keeps its destroy operation so it plans a
		// destroy, and never applies: RunRepository.LifecycleOperation finishes it as a
		// plan-only run.
		if cv.Speculative && applyable && req.Data.Attributes.PlanOnly != nil {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", speculativeConfigurationApplyDetail)
			return
		}
	}
	canApply, err := h.rbacService.CheckRunPermission(ctx, userID, workspaceID, workspace.ProjectID, "apply")
	if err != nil {
		apierror.Internal(c, "Checking permission to apply runs", err)
		return
	}
	if operation == models.RunOperationDestroy && !speculative && !canApply {
		apierror.RefuseInProject(c, h.rbacService, userID, workspace.ProjectID, "You need permission to apply runs to queue a destroy run.", "Workspace not found")
		return
	}

	if configVersionID == nil && workspace.VCSConnectionID == nil && workspace.VCSRepository != "" {
		detail := "The workspace's VCS connection was removed."
		if account := workspace.VCSDetachedAccountName; account != nil && *account != "" {
			detail = fmt.Sprintf("The workspace's VCS connection was removed for account %q.", *account)
		}
		jsonapi.WriteError(c, http.StatusConflict, jsonapi.TitleConflict, detail)
		return
	}

	// A run of a VCS-backed workspace created without a configuration version clones nothing here
	// (#938): it gets a configuration version in status fetching, which an executor fills with the
	// branch head through the configuration_snapshot work item created with the run. The run is
	// offered only once that version is uploaded. This holds in agent mode too, where the old
	// fallback below planned whatever configuration the workspace held last.
	vcsBacked := workspace.VCSConnectionID != nil && workspace.VCSRepository != ""
	var fetching *models.ConfigurationVersion
	if vcsBacked {
		// The connection must be one of the workspace's own organization. A workspace row stored
		// before a write checked its connection may name one of another organization; that one is
		// not found here, exactly like one that no longer exists, and no run is created.
		scope := h.vcsConnectionRepo.OrganizationScope().WithContext(c.Request.Context())
		if _, err := scope.VCSConnectionForProject(*workspace.VCSConnectionID, workspace.ProjectID); err != nil {
			jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", repository.ErrVCSConnectionUnavailable.Error())
			return
		}
	}
	if configVersionID == nil && vcsBacked {
		// Created only with the run, below: a request refused on the way leaves no version behind.
		fetching = &models.ConfigurationVersion{
			WorkspaceID: workspaceID, Status: models.ConfigurationVersionStatusFetching, Source: "tfe-vcs",
			Speculative: operation == models.RunOperationPlanOnly,
		}
	}

	// TFE-compatible: a run created without an explicit configuration-version on a workspace without
	// VCS uses the workspace's latest configuration version (go-tfe RunCreateOptions.ConfigurationVersion
	// is optional - e.g. tfe_workspace_run never sets it). Without this fallback the run has no config
	// and the plan fails with "No configuration files". The latest is the newest one a run can use,
	// uploaded and not speculative (#1227): a newer pending or errored upload, or a speculative
	// `terraform plan` upload, does not displace it.
	//
	// A workspace with none a run can use refuses the run before it is queued: an executor would
	// plan with no configuration at all, and a destroy plan of the workspace's state succeeds
	// without one. The 422 and its wording are ours, as for the destroy check above; a failed read
	// is a 500, never a run without its configuration.
	if configVersionID == nil && !vcsBacked {
		currentCV, cvErr := h.configVersionRepo.GetCurrentByWorkspaceID(workspaceID)
		switch {
		case errors.Is(cvErr, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", noUsableConfigurationVersionDetail)
			return
		case cvErr != nil:
			apierror.Internal(c, "Failed to read the workspace's configuration version", cvErr)
			return
		}
		configVersionID = &currentCV.ID
		logger.Infof("Run creation: no configuration-version supplied, defaulting to workspace's current %s", *configVersionID)
	}

	// TFE execution-settings inheritance, resolved at run time down the chain
	// workspace -> project (tfe_project_settings) -> organization (tfe_organization_default_settings)
	// by the shared level rule, which the orchestrator also routes on.
	effectiveAgentPoolID := settings.EffectiveExecution(workspace).Value.PoolID

	// The run's identity binding, by the same level rule, must be one its pool offers (#933, D8,
	// AC44). Check it before superseding any existing run.
	if _, err := h.runRepo.IdentityBindings().Offered(workspace.Project.OrganizationID, settings.EffectiveWorkspaceIdentity(workspace).Value, effectiveAgentPoolID); err != nil {
		if errors.Is(err, repository.ErrBindingNotOffered) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
			return
		}
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	// TFE-compatible: Auto-cancel previous pending/running/planned runs based on operation type
	// This uses the centralized auto-cancel logic. A run on a speculative configuration version
	// supersedes as the plan-only run it is (RunRepository.LifecycleOperation): a speculative
	// destroy, which `plan -destroy` creates, never applies, so it must not cancel a deployment
	// waiting for approval the way a destroy does.
	supersedes := operation
	if speculative {
		supersedes = models.RunOperationPlanOnly
	}
	runRepo := h.runRepo.WithContext(c.Request.Context())
	retryProjectChange := func() {
		if retryMove {
			h.createRun(c, req, userID, false)
		} else {
			writeWorkspaceProjectChanged(c)
		}
	}
	reuse := canApply && !attrs.carriesRunOptions()
	// A caller with only Plan can queue a confirmable run. Save no automatic apply intent.
	autoApply := canApply && runAutoApply(attrs, workspace.AutoApply)
	logger.Infof("Run creation: operation=%s applyable=%v auto_apply=%v", operation, applyable, autoApply)

	// TFE-compatible: every run plans first. A plan-and-apply or destroy run then waits at `planned`
	// for a confirmation, unless its AutoApply is set: the caller's `auto-apply`, or the workspace's
	// setting when the caller sent none. A plan-only run has no apply phase.
	run := &models.Run{
		WorkspaceID:            workspaceID,
		ConfigurationVersionID: configVersionID,
		CreatedBy:              &userID,
		Status:                 models.RunStatusPending,
		Operation:              operation,
		Message:                req.Data.Attributes.Message,
		AutoApplyAfterPlan:     applyable, // the "has an apply phase" marker; see above
		AutoApply:              autoApply, // go-tfe `auto-apply`, defaulting to the workspace's
		AutoApplyExplicit:      canApply && attrs.AutoApply != nil && *attrs.AutoApply,
		AllowEmptyApply:        canApply && attrs.AllowEmptyApply != nil && *attrs.AllowEmptyApply,
		Source:                 runCreateSource(c),
		TargetAddrs:            attrs.TargetAddrs,
		ReplaceAddrs:           attrs.ReplaceAddrs,
		SkipRefresh:            attrs.Refresh != nil && !*attrs.Refresh,
		RefreshOnly:            attrs.RefreshOnly != nil && *attrs.RefreshOnly,
		Variables:              sealedVariables,
		AgentPoolID:            effectiveAgentPoolID, // workspace pool, or the inherited project default
	}

	if len(run.TargetAddrs) == 0 {
		run.TargetAddrs = nil
	}
	if len(run.ReplaceAddrs) == 0 {
		run.ReplaceAddrs = nil
	}
	var duplicate *models.Run
	switch {
	case fetching != nil:
		// The fetching version and the run are created in one transaction.
		err = runRepo.CreateRunCapture(c.Request.Context(), fetching, run, workspace, func(runs *repository.RunRepository) {
			if canApply {
				tfservice.AutoCancelConflictingRuns(runs, workspaceID, supersedes)
			}
		})
	case canApply:
		duplicate, err = runRepo.CreateOrReuse(run, workspace.ProjectID, func(locked *repository.RunRepository, versions *repository.ConfigurationVersionRepository) *models.Run {
			tfservice.AutoCancelConflictingRuns(locked, workspaceID, supersedes)

			// A CLI retry gets the pending run it already created, with the same operation and
			// configuration version, only while the project used for authorization still holds.
			// A request with non-default run options always gets a run of its own.
			if !reuse {
				return nil
			}
			recentRuns, _, err := locked.ListByWorkspace(workspaceID, 10, 0)
			if err != nil {
				return nil
			}
			now := time.Now()
			for _, existingRun := range recentRuns {
				if now.Sub(existingRun.CreatedAt) < 10*time.Second &&
					existingRun.Operation == operation &&
					existingRun.Status == models.RunStatusPending &&
					sameRunConfiguration(versions, &existingRun, configVersionID) &&
					runHasDefaultOptions(locked, &existingRun) {
					return &existingRun
				}
			}
			return nil
		})
	default:
		err = runRepo.Create(run, workspace.ProjectID)
	}
	if err != nil {
		if errors.Is(err, repository.ErrWorkspaceProjectChanged) {
			retryProjectChange()
			return
		}
		if errors.Is(err, repository.ErrCaptureLinkChanged) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workspace's repository changed while creating the run. Try again.")
			return
		}
		if errors.Is(err, repository.ErrWorkItemParentDeleting) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workspace, project or organization is being deleted. Try again.")
			return
		}
		if errors.Is(err, repository.ErrWorkItemParentGone) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "The workspace, project or organization was deleted.")
			return
		}
		// If another request created this run, use it only in the project authorized above.
		if reuse && (strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique")) {
			var latest *models.Run
			lookupErr := runRepo.WithWorkspaceProject(workspaceID, workspace.ProjectID, func(locked *repository.RunRepository, _ *repository.ConfigurationVersionRepository) {
				recent, err := locked.ListByWorkspaceAndOperationAndConfigVersion(workspaceID, operation, configVersionID, 1)
				if err == nil && len(recent) > 0 && runHasDefaultOptions(locked, &recent[0]) {
					latest = &recent[0]
				}
			})
			if errors.Is(lookupErr, repository.ErrWorkspaceProjectChanged) {
				retryProjectChange()
				return
			}
			if lookupErr == nil && latest != nil {
				jsonapi.WriteDocument(c, http.StatusCreated, h.runResource(c, latest, nil))
				return
			}
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create the run")
		return
	}

	if duplicate != nil {
		jsonapi.WriteDocument(c, http.StatusCreated, h.runResource(c, duplicate, nil))
		return
	}

	// Reload run to ensure all fields are populated
	run, err = h.runRepo.GetByID(run.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve created run")
		return
	}

	keys := make([]string, 0, len(sealedVariables))
	for _, v := range sealedVariables {
		keys = append(keys, v.Key)
	}
	res := h.runResource(c, run, nil)
	res.Attributes.Variables = runVariableKeyList(keys)
	jsonapi.WriteDocument(c, http.StatusCreated, res)
}

// runHasDefaultOptions excludes a run with any stored option from either retry path.
func runHasDefaultOptions(runs *repository.RunRepository, run *models.Run) bool {
	if len(run.TargetAddrs) != 0 || len(run.ReplaceAddrs) != 0 || run.SkipRefresh || run.RefreshOnly {
		return false
	}
	keys, err := runs.RunVariableKeys(run.ID)
	return err == nil && len(keys) == 0
}

// authorizeRun loads a run by ID and enforces the caller's run permission at the
// given level ("read" for views, "apply" or a named force action for lifecycle actions) - AUD-010. The
// run action/read endpoints previously performed no RBAC check, so any
// authenticated user (incl. JWT identities, which bypass the org wall) could read
// another tenant's plan/apply logs or cancel/discard/force-execute their runs by
// run ID. Returns the loaded run on success; writes the JSON:API error and returns
// (nil, false) otherwise.
func (h *RunHandlerV2) authorizeRun(c *gin.Context, runID, level string) (*models.Run, bool) {
	return h.authorizeRunAs(c, runID, level, "Run not found")
}

// authorizeRunAs is authorizeRun for a route that names an object of the run: missing is what that route
// answers for an ID that names nothing.
func (h *RunHandlerV2) authorizeRunAs(c *gin.Context, runID, level, missing string) (*models.Run, bool) {
	return h.authorizeRunUsing(c, runID, level, missing, h.runRepo.GetByID)
}

// authorizeRunMetadata is authorizeRun for a route that shows no plan content, so it also answers for a
// run whose saved plan output cannot be opened.
func (h *RunHandlerV2) authorizeRunMetadata(c *gin.Context) (*models.Run, bool) {
	return h.authorizeRunUsing(c, c.Param("id"), "read", "Run not found", h.runRepo.WithContext(c.Request.Context()).GetLiveRunWithoutPlan)
}

// authorizeRunPhase is authorizeRun for a phase of the run, whose status and log URL do not need the
// plan. planReadable is false for a run without its plan output, because it cannot be opened.
func (h *RunHandlerV2) authorizeRunPhase(c *gin.Context) (run *models.Run, planReadable, ok bool) {
	planReadable = true
	run, ok = h.authorizeRunUsing(c, c.Param("id"), "read", "Run not found", func(id string) (*models.Run, error) {
		run, err := h.runRepo.GetByID(id)
		if errors.Is(err, models.ErrUnreadablePlanOutput) {
			planReadable = false
			return h.runRepo.WithContext(c.Request.Context()).GetLiveRunWithoutPlan(id)
		}
		return run, err
	})
	return run, planReadable, ok
}

func (h *RunHandlerV2) authorizeRunUsing(c *gin.Context, runID, level, missing string, load func(string) (*models.Run, error)) (*models.Run, bool) {
	if runID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid run ID")
		return nil, false
	}
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, false
	}
	run, err := load(runID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run not found")
		return nil, false
	}
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		switch {
		case level == "read":
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		case errors.Is(err, gorm.ErrRecordNotFound):
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", missing)
		default:
			apierror.Internal(c, "Checking run permissions", err)
		}
		return nil, false
	}
	ctx := c.Request.Context()
	permission := level
	force := level == "force-cancel" || level == "force-execute"
	if force {
		permission = "apply"
	}
	allowed, err := h.rbacService.CheckRunPermission(ctx, user.ID, run.WorkspaceID, workspace.ProjectID, permission)
	if err == nil && allowed && force {
		allowed, err = h.checkForceRunPermission(ctx, user.ID, workspace, level)
	}
	if err != nil && permission == "apply" {
		apierror.Internal(c, "Checking run permissions", err)
		return nil, false
	}
	if err != nil || !allowed {
		detail := "You do not have permission to read this run"
		if permission == "apply" {
			detail = "You need permission to apply runs in this workspace."
			if level == "force-cancel" {
				detail = "You need admin access to this workspace to force-cancel a run."
			}
			detail = runPermissionRefusal(ctx, detail)
		}
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, detail, missing)
		return nil, false
	}
	return run, true
}

// statusAwaitingDecision is go-tfe's RunPostPlanAwaitingDecision. The Terraform and OpenTofu CLIs read
// the run every three seconds while they ask for an override, and give the prompt up on any status
// but this one and policy_override: terraform apply then exits 0 without applying (#1622).
// terraform-provider-tfe fails on this status, and does not continue from policy_override, so no
// status serves both clients. It is never stored, and only a read by the CLI reports it: the run
// keeps its *_running status for every other caller.
const statusAwaitingDecision = "post_plan_awaiting_decision"

// isCloudIntegration reports whether the X-Terraform-Integration header value is the one the cloud
// backend of the Terraform and OpenTofu CLIs sends with every request. terraform-provider-tfe sends
// no such header. It says how to word an answer and must never decide what a caller may do.
func isCloudIntegration(header string) bool { return header == "cloud" }

// Get returns a single run by ID (TFE-compatible)
// GET /api/v2/runs/:id
func (h *RunHandlerV2) Get(c *gin.Context) {
	repo := h.runRepo.WithContext(c.Request.Context())
	run, ok := h.authorizeRunUsing(c, c.Param("id"), "read", "Run not found", repo.GetLiveRunWithoutPlan)
	if !ok {
		return
	}

	hasChanges := false
	if runReportsChanges(run.Operation, run.Status) {
		var err error
		hasChanges, err = repo.LivePlanIndicatesChanges(run.ID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run not found")
			return
		}
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
	}

	keys, err := repo.RunVariableKeys(run.ID)
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	stageRepo := h.taskStageRepo.WithContext(c.Request.Context())
	var stageIDs []string
	var doc jsonapi.Document
	if slices.Contains(splitList(c.Query("include")), "task_stages") {
		stages, err := stageRepo.ListByRun(run.ID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		stageIDs = make([]string, 0, len(stages))
		included := make([]jsonapi.Resource[TaskStageAttributes], 0, len(stages))
		canOverride := len(stages) > 0 && h.callerCanOverride(c, run)
		for i := range stages {
			stageIDs = append(stageIDs, stages[i].ID)
			included = append(included, formatTaskStage(&stages[i], canOverride))
		}
		doc.Included = included
	} else {
		idsByRun, err := stageRepo.IDsByRuns([]string{run.ID})
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		stageIDs = idsByRun[run.ID]
	}
	res := h.runResource(c, run, runTaskStageRelationship(stageIDs))
	res.Attributes.HasChanges = hasChanges
	res.Attributes.Variables = runVariableKeyList(keys)
	if !h.linkPreparation(c, run, &res) {
		return
	}
	if isCloudIntegration(c.GetHeader("X-Terraform-Integration")) {
		waiting, err := stageRepo.AwaitsOverride(run.ID)
		if err != nil {
			jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
			return
		}
		if waiting {
			res.Attributes.Status = statusAwaitingDecision
		}
	}
	doc.Data = res
	jsonapi.WriteDoc(c, http.StatusOK, doc)
}

// GetOutputs returns outputs from the state version created by this run (TFE-aligned).
// GET /api/v2/runs/:id/outputs
// Returns 404 when the run has no associated state version (e.g. not yet applied, or destroy).
func (h *RunHandlerV2) GetOutputs(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid run ID")
		return
	}

	run, err := h.runRepo.GetWorkspaceRun(c.Request.Context(), id)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Run not found")
		return
	}

	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	ok, err := h.rbacService.CheckStateVersionPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID, "read-outputs")
	if err != nil || !ok {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Insufficient permissions to view run outputs", "Run not found")
		return
	}

	version, err := h.stateVersionRepo.GetByRunID(run, workspace.ProjectID)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		apierror.Internal(c, "Reading run state version", err)
		return
	}
	if err != nil || version == nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "No state version for this run")
		return
	}

	if !processVersion(c, h.stateService, version, nil) {
		return
	}
	writeMaterializedOutputs(c, h.stateService, h.stateOutputRepo, version, canReadFullState(c, h.rbacService, user.ID, workspace))
}

// ListTaskStages (GET /api/v2/runs/:id/task-stages) lives in task_stages.go with the rest of the
// run-task read surface - it replaced the pre-run-tasks empty stub.

// planSummary is the change summary of a plan resource: its counts, taken from the plan JSON's
// resource and output changes with the counts the completion stored as a fallback, and has-changes.
type planSummary struct {
	additions, changes, destructions, imports, outputChanges int
	hasChanges                                               bool
}

func summarizePlan(output models.PlanOutput) planSummary {
	// Calculate resource counts from plan output if available
	resourceAdditions := 0
	resourceChanges := 0
	resourceDestructions := 0
	resourceImports := 0

	if output != nil {
		// Terraform plan JSON format: resource_changes is an array
		// Compute counts from the resource_changes array (matches TFE behavior)
		if resourceChangesArray, ok := output["resource_changes"].([]interface{}); ok {
			for _, change := range resourceChangesArray {
				if changeMap, ok := change.(map[string]interface{}); ok {
					if changeData, ok := changeMap["change"].(map[string]interface{}); ok {
						if importing, ok := changeData["importing"].(map[string]interface{}); ok && importing != nil {
							resourceImports++
						}
						if actions, ok := changeData["actions"].([]interface{}); ok {
							// Count each action type
							for _, a := range actions {
								if actionStr, ok := a.(string); ok {
									switch actionStr {
									case "create":
										resourceAdditions++
									case "update":
										resourceChanges++
									case "delete":
										resourceDestructions++
									case "read":
										// Read actions don't count as changes
									case "no-op":
										// No-op actions don't count as changes
									}
								}
							}
						}
					}
				}
			}
		}

		// Fallback: Check for pre-computed counts (if stored separately)
		if addCount, ok := output["resource_additions"].(float64); ok && resourceAdditions == 0 {
			resourceAdditions = int(addCount)
		}
		if destroyCount, ok := output["resource_destructions"].(float64); ok && resourceDestructions == 0 {
			resourceDestructions = int(destroyCount)
		}
		// Also check for AddCount, ChangeCount, DestroyCount (from our plugin, if stored)
		if addCount, ok := output["AddCount"].(float64); ok && resourceAdditions == 0 {
			resourceAdditions = int(addCount)
		}
		if changeCount, ok := output["ChangeCount"].(float64); ok && resourceChanges == 0 {
			resourceChanges = int(changeCount)
		}
		if destroyCount, ok := output["DestroyCount"].(float64); ok && resourceDestructions == 0 {
			resourceDestructions = int(destroyCount)
		}
	}

	// Count output changes from the plan JSON
	outputChangeCount := 0
	if output != nil {
		if outputChanges, ok := output["output_changes"].(map[string]interface{}); ok {
			for _, change := range outputChanges {
				if changeMap, ok := change.(map[string]interface{}); ok {
					if actions, ok := changeMap["actions"].([]interface{}); ok {
						for _, a := range actions {
							if actionStr, ok := a.(string); ok && actionStr != "no-op" {
								outputChangeCount++
								break
							}
						}
					}
				}
			}
		}
		// Fallback to pre-computed count
		if occ, ok := output["OutputChangeCount"].(float64); ok && outputChangeCount == 0 {
			outputChangeCount = int(occ)
		}
	}

	// has-changes: a count above zero, or what the run's has-changes reads (models.PlanOutput's
	// IndicatesChanges), which also counts a resource moved or imported with no-op actions.
	hasChanges := resourceAdditions > 0 || resourceChanges > 0 || resourceDestructions > 0 || outputChangeCount > 0 ||
		output.IndicatesChanges()
	return planSummary{
		additions: resourceAdditions, changes: resourceChanges, destructions: resourceDestructions,
		imports: resourceImports, outputChanges: outputChangeCount, hasChanges: hasChanges,
	}
}

// GetPlan returns the plan output for a run (TFE-compatible)
// GET /api/v2/runs/:id/plan
func (h *RunHandlerV2) GetPlan(c *gin.Context) {
	run, planReadable, ok := h.authorizeRunPhase(c)
	if !ok {
		return
	}

	summary := summarizePlan(run.PlanOutput)
	resourceAdditions, resourceChanges, resourceDestructions := summary.additions, summary.changes, summary.destructions
	resourceImports, hasChanges := summary.imports, summary.hasChanges
	if !planReadable {
		var err error
		if hasChanges, err = h.runRepo.WithContext(c.Request.Context()).LivePlanIndicatesChanges(run.ID); err != nil {
			apierror.Internal(c, "Reading whether the plan has changes", err)
			return
		}
	}

	// The plan's own status: finished once the plan finished, whatever happened to the run after
	// (planPhase). go-tfe's plan log reader stops streaming at finished, errored, canceled or
	// unreachable, so the plan must not read running again while the run applies.
	planStatus, planStatusTimestamps := planPhase(run)

	attributes := PlanAttributes{
		ExecutionDetails:     ExecutionDetails{Mode: "remote"},
		HasChanges:           hasChanges,
		ResourceAdditions:    resourceAdditions,
		ResourceChanges:      resourceChanges,
		ResourceDestructions: resourceDestructions,
		ResourceImports:      resourceImports,
		Status:               planStatus,
		StatusTimestamps:     planStatusTimestamps,
	}

	// TFE-compatible: the plan JSON (resource_changes, planned_values, ...) rides along for the
	// frontend when present.
	// Its values need full-state read, as the plan JSON itself does. A run reader without it gets
	// the plan's structure, which is all protected delivery puts in this document for anyone.
	canReadFullPlan := h.canReadPrivatePlan(c, run)
	structureOnly := ProtectedPlanDeliveryEnabled() || !canReadFullPlan
	if len(run.PlanOutput) > 0 {
		if structureOnly {
			attributes.PlanJSON = projectPlanStructure(run.PlanOutput)
		} else {
			attributes.PlanJSON = maps.Clone(run.PlanOutput)
			delete(attributes.PlanJSON, models.PlanOutputGeneratedTFCEnvironmentKey)
		}
		if run.RefreshOnly {
			attributes.PlanJSON["resource_drift_count"] = run.PlanOutput.ResourceDriftCount()
		}
	}

	// TFE-compatible: log-read-url should be an absolute URL
	// TFE includes log-read-url for all runs (even pending/running), but the endpoint returns empty until logs are ready
	// Build absolute URL using request headers (respects X-Forwarded-Host, X-Forwarded-Proto)
	scheme := "http"
	if c.GetHeader("X-Forwarded-Proto") == "https" || c.Request.TLS != nil {
		scheme = "https"
	}

	host := c.GetHeader("X-Forwarded-Host")
	if host == "" {
		host = c.Request.Host
	}
	if host == "" {
		host = "localhost:8022"
	}

	// AUD-045: emit a run-scoped log token in the log-read-url instead of the caller's bearer
	// token (which would leak into proxy logs / history). The link works for logtoken.Grace from
	// issue, and beyond that while the run is unfinished and for logtoken.Grace after it ends. If
	// no scoped token can be minted (no user in context / signing disabled) the URL is emitted
	// without a token.
	attributes.LogReadURL = buildLogReadURL(c, scheme, host, run.ID, "plan")

	// TFE Plans API requires relationships.state-versions and links (self, json-output).
	document := jsonapi.Resource[PlanAttributes]{
		ID:            run.ID,
		Type:          "plans",
		Attributes:    attributes,
		Relationships: PhaseRelationships{StateVersions: jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}}},
		Links: PlanLinks{
			Self:       fmt.Sprintf("%s://%s/api/v2/plans/%s", scheme, host, run.ID),
			JSONOutput: fmt.Sprintf("%s://%s/api/v2/plans/%s/json-output", scheme, host, run.ID),
		},
	}
	if structureOnly {
		c.Header("Cache-Control", "private, no-store")
		jsonapi.WriteDocumentMeta(c, http.StatusOK, document, map[string]any{
			"capabilities": map[string]bool{"stackweaver-protected-plan-v1": true},
			"permissions":  map[string]bool{"can-read-full-plan": canReadFullPlan},
		})
		return
	}
	jsonapi.WriteDocument(c, http.StatusOK, document)
}

// runHasApplyPhase reports whether a run operation produces an apply phase, and
// therefore apply logs.
//
// Destroy runs use the same two-phase plan/apply flow as plan-and-apply, and their
// output is stored under the "apply" phase by both the platform runner
// (backend/cmd/runner/main.go) and agent mode (handlers/runner_agent.go JobLogs).
//
// This predicate is shared by GetApply and GetApplyLogs deliberately: the two had
// drifted apart, with GetApply admitting destroy while GetApplyLogs rejected it, so
// destroy logs were stored but unreachable (#107). Keeping one definition stops them
// diverging again.
func runHasApplyPhase(op models.RunOperation) bool {
	return op == models.RunOperationPlanAndApply || op == models.RunOperationDestroy
}

// GetApply returns the apply output for a run (TFE-compatible)
// GET /api/v2/applies/:id
// Per TFE API docs: https://developer.hashicorp.com/terraform/enterprise/api-docs/applies
// Apply ID = Run ID, for every run
func (h *RunHandlerV2) GetApply(c *gin.Context) {
	// Apply ID = Run ID (same pattern as Plan ID = Run ID)
	stored, _, ok := h.authorizeRunPhase(c)
	if !ok {
		return
	}
	// A run on a speculative configuration version is plan-only whatever its stored operation,
	// so its apply is unreachable like any plan-only run's.
	op, err := h.runRepo.WithContext(c.Request.Context()).LifecycleOperation(stored)
	if err != nil {
		apierror.Internal(c, "Failed to read the run's configuration version", err)
		return
	}
	lifecycleRun := *stored
	lifecycleRun.Operation = op
	run := &lifecycleRun

	// Every run has an apply; a plan-only run's is unreachable, as is any apply that will never
	// run (applyPhase), and it counts no resources.
	// Calculate resource counts from stored phase state or plan output
	resourceAdditions := 0
	resourceChanges := 0
	resourceDestructions := 0
	resourceImports := 0
	var applyResources []models.ResourceState

	// Try to get stored phase state first. An applying run that no launcher has claimed yet (a
	// re-queued lost apply) still carries the lost attempt's number until the claim increments
	// it, so its stored progress and apply log belong to the lost attempt: serve none of it, and
	// count from the plan output until the claim (#1476).
	readsProgress := runHasApplyPhase(run.Operation) &&
		(run.Status != models.RunStatusApplying || run.DispatchedAt != nil)
	protected := ProtectedPlanDeliveryEnabled()
	readsOutput := !protected || h.canReadRunOutput(c, run)
	var phaseState *models.RunPhaseState
	if readsProgress {
		if protected {
			phaseState, err = h.phaseStateRepo.GetByRunIDAndPhase(run.ID, runnercontract.MutationProgressPhase(run.Attempt))
		}
		if readsOutput && (err != nil || phaseState == nil) {
			phaseState, err = h.phaseStateRepo.GetByRunIDAndPhase(run.ID, "apply")
		}
	}
	if err == nil && phaseState != nil {
		// Use stored state
		applyResources = phaseState.Resources
		resourceAdditions = phaseState.Summary.Additions
		resourceChanges = phaseState.Summary.Changes
		resourceDestructions = phaseState.Summary.Destructions
	} else if readsOutput && h.storageClient != nil && readsProgress {
		// Fallback: parse apply logs from storage (e.g. self-hosted destroy runs) so apply-resources and status update
		if logsBytes, getErr := logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, run.ID, "apply"); getErr == nil && len(logsBytes) > 0 {
			logsStr := string(logsBytes)
			var plannedResources []logparser.PlannedResource
			if run.PlanOutput != nil {
				plannedResources = logparser.ExtractPlannedResourcesFromPlanOutput(map[string]interface{}(run.PlanOutput))
			}
			if parseResult, parseErr := logparser.ParseApplyLogs(logsStr, plannedResources); parseErr == nil {
				applyResources = parseResult.Resources
				resourceAdditions = parseResult.Summary.Additions
				resourceChanges = parseResult.Summary.Changes
				resourceDestructions = parseResult.Summary.Destructions
			}
		}
	}
	if len(applyResources) == 0 && run.PlanOutput != nil && runHasApplyPhase(run.Operation) {
		// Fallback: counts from plan output only
		if resourceChangesArray, ok := run.PlanOutput["resource_changes"].([]interface{}); ok {
			for _, change := range resourceChangesArray {
				if changeMap, ok := change.(map[string]interface{}); ok {
					if changeData, ok := changeMap["change"].(map[string]interface{}); ok {
						if actions, ok := changeData["actions"].([]interface{}); ok {
							for _, a := range actions {
								if actionStr, ok := a.(string); ok {
									switch actionStr {
									case "create":
										resourceAdditions++
									case "update":
										resourceChanges++
									case "delete":
										resourceDestructions++
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// The apply's own status (applyPhase): pending until it starts, unreachable when it never will.
	applyStatus, applyStatusTimestamps := applyPhase(run)
	if protected && readsOutput && applyStatus == phaseCanceled && h.canceledApplyMayReport(run) {
		key := runnercontract.PrivateDiagnosticExcerptKey(run.ID, "apply", run.Attempt)
		if _, err := h.storageClient.Stat(c.Request.Context(), key); errors.Is(err, storage.ErrNotFound) {
			// go-tfe also checks apply status after repeated empty log reads.
			applyStatus = phaseRunning
			applyStatusTimestamps.CanceledAt = ""
		}
	}

	attributes := ApplyAttributes{
		ExecutionDetails:     ExecutionDetails{Mode: "remote"},
		Status:               applyStatus,
		StatusTimestamps:     applyStatusTimestamps,
		ResourceAdditions:    resourceAdditions,
		ResourceChanges:      resourceChanges,
		ResourceDestructions: resourceDestructions,
		ResourceImports:      resourceImports,
	}

	// apply-resources rides along when stored phase state exists (StackWeaver extension).
	if len(applyResources) > 0 {
		out := make([]ApplyResourceState, len(applyResources))
		for i, res := range applyResources {
			out[i] = ApplyResourceState{
				Address:       res.Address,
				Status:        res.Status,
				Action:        res.Action,
				ResourceID:    res.ResourceID,
				ErrorMessage:  res.ErrorMessage,
				Details:       res.Details,
				ResourceIndex: res.ResourceIndex,
			}
			if res.CreatedAt != nil {
				out[i].CreatedAt = jsonapi.FormatTime(*res.CreatedAt)
			}
		}
		attributes.ApplyResources = out
	}

	// Build log-read-url (TFE-compatible)
	scheme := "http"
	if c.GetHeader("X-Forwarded-Proto") == "https" || c.Request.TLS != nil {
		scheme = "https"
	}

	host := c.GetHeader("X-Forwarded-Host")
	if host == "" {
		host = c.Request.Host
	}
	if host == "" {
		host = "localhost:8022"
	}

	// AUD-045: run-scoped log token instead of the caller's bearer token (see the plan response
	// builder above).
	attributes.LogReadURL = buildLogReadURL(c, scheme, host, run.ID, "apply")

	// TFE Applies API: relationships.state-versions and a self link.
	jsonapi.WriteDocument(c, http.StatusOK, jsonapi.Resource[ApplyAttributes]{
		ID:            run.ID, // Apply ID = Run ID
		Type:          "applies",
		Attributes:    attributes,
		Relationships: PhaseRelationships{StateVersions: jsonapi.ManyRelationship{Data: []jsonapi.ResourceID{}}},
		Links:         jsonapi.SelfLink{Self: fmt.Sprintf("%s://%s/api/v2/applies/%s", scheme, host, run.ID)},
	})
}

// sliceLogBytes applies a TFE-style byte offset/limit window to a full log buffer
// read from object storage (the Redis path slices server-side via GETRANGE, so it does
// not need this). offset and limit are byte positions; limit <= 0 means "to the end";
// an offset at or beyond the end yields an empty slice ("no new bytes yet").
func sliceLogBytes(logs []byte, offset, limit int) []byte {
	if offset <= 0 && limit <= 0 {
		return logs
	}
	if offset >= len(logs) {
		return []byte{}
	}
	end := len(logs)
	if limit > 0 && limit < end-offset {
		end = offset + limit
	}
	return logs[offset:end]
}

// fetchPhaseLogs returns the log of one run phase and its length, reading the live Redis buffer first
// and falling back to object storage.
//
// Both the remote and the agent execution paths stream output through this same buffer (AUD-028)
// and copy it to storage once at completion, so both want identical read behaviour. GetLogs had
// it; GetPlanLogs and GetApplyLogs read storage only, which made live output invisible for the
// entire duration of every agent run - the UI showed nothing until the run finished, and anything
// polling the phase endpoints (including the cancel-mid-apply E2E) could never observe an
// in-flight apply (#676). Three hand-rolled copies of this logic are what let the fix land on one
// endpoint and miss two, hence the shared helper.
//
// Returns (log, length, true) when the caller should continue. When it returns false the HTTP response
// has already been written.
func (h *RunHandlerV2) fetchPhaseLogs(c *gin.Context, run *models.Run, phase string, offset, limit int, fallback []byte) (io.Reader, int64, bool) {
	runID := run.ID

	// A re-dispatched phase may have switched to storage while Redis still
	// holds output from the previous attempt.
	preferStorage := run.ClaimedPhase == phase && run.PhaseAttempt > 1
	if phase == "plan" && run.ClaimedPhase == "apply" {
		// The apply's claim counter excludes the plan's attempts.
		preferStorage = run.Attempt-run.PhaseAttempt > 1
	}
	var stored []byte
	var err error
	if preferStorage && h.storageClient != nil {
		stored, err = logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, runID, phase)
		if err == nil {
			logs := sliceLogBytes(stored, offset, limit)
			return bytes.NewReader(logs), int64(len(logs)), true
		}
	}

	if h.logBufferService != nil {
		ctx := c.Request.Context() // AUD-048: a disconnected log-poller cancels the Redis/MinIO fetch
		live, size, status, rErr := h.logBufferService.OpenWithStatus(ctx, runID, phase, offset, limit)
		active := (phase == "plan" && run.Status == models.RunStatusPlanning) ||
			(phase == "apply" && run.Status == models.RunStatusApplying)
		switch {
		case rErr != nil:
			logger.Infof("[LOGS] Error getting logs from Redis for run %s phase %s: %v", runID, phase, rErr)
		case size > 0 || status.Finalized || (status.Present && active):
			// A client that read the final text and ETX together still requests the empty tail.
			return live, size, true
		}
	}

	if h.storageClient == nil {
		if fallback != nil {
			logs := sliceLogBytes(fallback, offset, limit)
			return bytes.NewReader(logs), int64(len(logs)), true
		}
		jsonapi.WriteError(c, http.StatusServiceUnavailable, "Service Unavailable", "Storage client not initialized")
		return nil, 0, false
	}

	if !preferStorage {
		stored, err = logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, runID, phase)
	}
	if errors.Is(err, storage.ErrNotFound) && logarchive.PhaseEnded(run, phase) {
		// The phase stopped without a completion report. While an attempt runs, the output of the one
		// before it is left out: it ends with ETX, at which a reader stops.
		stored, err = h.storageClient.Get(c.Request.Context(), models.RunPartialLogKey(runID, phase))
	}
	if errors.Is(err, storage.ErrNotFound) && fallback != nil {
		stored, err = fallback, nil
	}
	if errors.Is(err, storage.ErrNotFound) {
		// TFE returns 200 OK with an empty body when logs do not exist yet.
		logger.Debugf("[LOGS] Run %s has no %s log yet: %v", runID, phase, err)
		c.Data(http.StatusOK, "text/plain", []byte(""))
		return nil, 0, false
	}
	if err != nil {
		logger.Warnf("Reading archived %s logs for run %s: %v", phase, runID, err)
		jsonapi.WriteErrorNoDetail(c, http.StatusServiceUnavailable, "Run logs are temporarily unavailable")
		return nil, 0, false
	}
	logs := sliceLogBytes(stored, offset, limit)
	return bytes.NewReader(logs), int64(len(logs)), true
}

// GetLogs returns the logs for a run (TFE-compatible)
// GET /api/v2/runs/:id/logs
// Supports all execution modes: remote, local, and agent
// TFE returns logs as plain text
// TFE supports token authentication via query parameter (for Terraform CLI)
func (h *RunHandlerV2) GetLogs(c *gin.Context) {
	logger.Infof("[LOGS DEBUG] GetLogs called for run ID: %s", c.Param("id"))

	run, ok := h.authorizeRunMetadata(c)
	if !ok {
		return
	}

	// Get workspace to check execution mode
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get workspace")
		return
	}

	// Determine phase for log retrieval
	// If phase query parameter is provided, use it (allows explicit phase selection)
	// Otherwise, determine phase based on run status (backward compatible)
	var phase string
	if phaseParam := c.Query("phase"); phaseParam != "" {
		// Explicit phase requested via query parameter
		// Validate that it's a valid phase for this operation
		// TFE-compatible: both plan-and-apply and destroy runs use "plan" and "apply" phases
		if run.Operation == models.RunOperationPlanAndApply || run.Operation == models.RunOperationDestroy {
			if phaseParam == "plan" || phaseParam == "apply" {
				phase = phaseParam
			} else {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid phase parameter. Must be 'plan' or 'apply'")
				return
			}
		} else {
			// A plan-only run has only its plan, whose logs are stored as the plan phase's.
			if phaseParam == "plan" || phaseParam == string(run.Operation) {
				phase = "plan"
			} else {
				jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Invalid phase parameter. Must be 'plan' for %s runs", run.Operation))
				return
			}
		}
	} else {
		// No phase parameter - use backward compatible behavior (determine by status)
		// TFE-compatible: destroy runs follow the same two-phase flow as plan-and-apply
		if run.Operation == models.RunOperationPlanAndApply || run.Operation == models.RunOperationDestroy {
			switch run.Status { //nolint:exhaustive // the final and legacy statuses share the default
			case models.RunStatusPending, models.RunStatusPlanning, models.RunStatusPlanned,
				models.RunStatusPrePlanRunning, models.RunStatusPrePlanCompleted,
				models.RunStatusPostPlanRunning, models.RunStatusPostPlanCompleted,
				models.RunStatusPreApplyRunning, models.RunStatusPreApplyCompleted: // confirmed but apply not dispatched: latest logs are the plan's
				phase = "plan"
			case models.RunStatusApplying, models.RunStatusApplied,
				models.RunStatusPostApplyRunning, models.RunStatusPostApplyCompleted:
				phase = "apply"
			default:
				// Every other status ended the run or never reached the apply: the latest logs
				// are the apply's once it started, else the plan's.
				phase = "plan"
				if run.ApplyStartedAt != nil {
					phase = "apply"
				}
			}
		} else {
			// A plan-only run's logs are its plan's, stored as the plan phase (JobOutput).
			phase = "plan"
		}
	}

	// Get offset and limit from query parameters (used for both Redis and MinIO)
	offset := 0
	if offsetStr := c.Query("offset"); offsetStr != "" {
		if parsedOffset, err := strconv.Atoi(offsetStr); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}
	limit := 0 // 0 means no limit
	if limitStr := c.Query("limit"); limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	if h.serveProtectedPhaseLog(c, workspace, run, phase, offset, limit) {
		return
	}
	// Handle different execution modes
	var logs []byte
	switch workspace.ExecutionMode {
	case "remote", "agent":
		// Remote and agent runs both stream through the Redis buffer and land in object storage
		// at completion, so they read identically. See fetchPhaseLogs.
		if log, size, ok := h.fetchPhaseLogs(c, run, phase, offset, limit, nil); ok {
			// The length is announced, so a log that ends early does not look complete.
			c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
		}
		return

	case "local":
		// Local execution: logs are generated on user's machine
		// For now, return 200 OK with empty body (local runs don't send logs to backend)
		// TODO: Implement log upload endpoint for local execution mode
		c.Data(http.StatusOK, "text/plain", []byte(""))
		return

	default:
		// Unknown execution mode, try to get logs from storage anyway
		if h.storageClient != nil {
			logs, err = logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, run.ID, string(run.Operation))
			if err != nil {
				// Return 200 OK with empty body when logs don't exist
				c.Data(http.StatusOK, "text/plain", []byte(""))
				return
			}
			logs = sliceLogBytes(logs, offset, limit)
		} else {
			// No storage client available, return 200 OK with empty body
			c.Data(http.StatusOK, "text/plain", []byte(""))
			return
		}
	}

	// An empty body signals "no new bytes yet" / end of stream, per TFE.
	c.Data(http.StatusOK, "text/plain", logs)
}

// GetPlanLogs returns the plan logs for a run (explicit endpoint)
// GET /api/v2/runs/:id/logs/plan
// Always returns plan logs (or empty if not available)
// TFE-compatible: Supports token authentication via query parameter
func (h *RunHandlerV2) GetPlanLogs(c *gin.Context) {
	logger.Infof("[LOGS DEBUG] GetPlanLogs called for run ID: %s", c.Param("id"))

	run, ok := h.authorizeRunMetadata(c)
	if !ok {
		return
	}

	// Get workspace to check execution mode
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get workspace")
		return
	}

	// Get offset and limit from query parameters
	offset := 0
	if offsetStr := c.Query("offset"); offsetStr != "" {
		if parsedOffset, err := strconv.Atoi(offsetStr); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}
	limit := 0 // 0 means no limit
	if limitStr := c.Query("limit"); limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	// Always use "plan" phase for this endpoint
	phase := "plan"
	if h.serveProtectedPhaseLog(c, workspace, run, phase, offset, limit) {
		return
	}

	// Handle different execution modes
	var logs []byte
	switch workspace.ExecutionMode {
	case "remote", "agent":
		// Remote and agent runs both stream through the Redis buffer and land in object storage
		// at completion, so they read identically. See fetchPhaseLogs.
		if log, size, ok := h.fetchPhaseLogs(c, run, phase, offset, limit, nil); ok {
			// The length is announced, so a log that ends early does not look complete.
			c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
		}
		return

	case "local":
		// Local execution: logs are generated on user's machine
		c.Data(http.StatusOK, "text/plain", []byte(""))
		return

	default:
		// Unknown execution mode, try to get logs from storage anyway
		if h.storageClient != nil {
			logs, err = logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, run.ID, "plan")
			if err != nil {
				c.Data(http.StatusOK, "text/plain", []byte(""))
				return
			}
			logs = sliceLogBytes(logs, offset, limit)
		} else {
			c.Data(http.StatusOK, "text/plain", []byte(""))
			return
		}
	}

	// An empty body signals "no new bytes yet" / end of stream, per TFE.
	c.Data(http.StatusOK, "text/plain", logs)
}

// GetApplyLogs returns the apply logs for a run (explicit endpoint)
// GET /api/v2/runs/:id/logs/apply
// Always returns apply logs (or empty if not available)
// TFE-compatible: Supports token authentication via query parameter
func (h *RunHandlerV2) GetApplyLogs(c *gin.Context) {
	logger.Infof("[LOGS DEBUG] GetApplyLogs called for run ID: %s", c.Param("id"))

	run, ok := h.authorizeRunMetadata(c)
	if !ok {
		return
	}

	// Rejecting destroy here made stored destroy logs unreachable even though the
	// frontend requests them via useRunPolling for destroy runs (#107).
	if !runHasApplyPhase(run.Operation) {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Apply logs only available for plan-and-apply and destroy runs")
		return
	}

	// Get workspace to check execution mode
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get workspace")
		return
	}

	// Get offset and limit from query parameters
	offset := 0
	if offsetStr := c.Query("offset"); offsetStr != "" {
		if parsedOffset, err := strconv.Atoi(offsetStr); err == nil && parsedOffset >= 0 {
			offset = parsedOffset
		}
	}
	limit := 0 // 0 means no limit
	if limitStr := c.Query("limit"); limitStr != "" {
		if parsedLimit, err := strconv.Atoi(limitStr); err == nil && parsedLimit > 0 {
			limit = parsedLimit
		}
	}

	// Always use "apply" phase for this endpoint
	phase := "apply"
	if h.serveProtectedPhaseLog(c, workspace, run, phase, offset, limit) {
		return
	}

	// Handle different execution modes
	var logs []byte
	switch workspace.ExecutionMode {
	case "remote", "agent":
		// Remote and agent runs both stream through the Redis buffer and land in object storage
		// at completion, so they read identically. See fetchPhaseLogs.
		if log, size, ok := h.fetchPhaseLogs(c, run, phase, offset, limit, nil); ok {
			// The length is announced, so a log that ends early does not look complete.
			c.DataFromReader(http.StatusOK, size, "text/plain", log, nil)
		}
		return

	case "local":
		// Local execution: logs are generated on user's machine
		c.Data(http.StatusOK, "text/plain", []byte(""))
		return

	default:
		// Unknown execution mode, try to get logs from storage anyway
		if h.storageClient != nil {
			logs, err = logbuffer.ReadStorageLog(c.Request.Context(), h.storageClient, run.ID, "apply")
			if err != nil {
				c.Data(http.StatusOK, "text/plain", []byte(""))
				return
			}
			logs = sliceLogBytes(logs, offset, limit)
		} else {
			c.Data(http.StatusOK, "text/plain", []byte(""))
			return
		}
	}

	// An empty body signals "no new bytes yet" / end of stream, per TFE.
	c.Data(http.StatusOK, "text/plain", logs)
}

// Apply applies a run (TFE-compatible)
// POST /api/v2/runs/:id/actions/apply
// TFE-compatible: Transitions a plan-and-apply run from "planned" to "applying" status
func (h *RunHandlerV2) Apply(c *gin.Context) {
	planRun, ok := h.authorizeRun(c, c.Param("id"), "apply")
	if !ok {
		return
	}
	workspace, err := h.workspaceRepo.GetByID(planRun.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve workspace")
		return
	}

	// A run on a speculative configuration version is plan-only whatever its stored operation
	// (repository.LifecycleOperation): a speculative destroy keeps its destroy operation only so
	// its plan is a destroy plan, and is never confirmed.
	op, err := h.runRepo.WithContext(c.Request.Context()).LifecycleOperation(planRun)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to read the run's configuration version")
		return
	}

	// TFE-compatible: For plan-and-apply and destroy runs, transition from "planned" to "applying" status
	// Destroy runs follow the same two-phase flow: plan -destroy, confirm, apply
	if op == models.RunOperationPlanAndApply || op == models.RunOperationDestroy {
		// Plan-and-apply or destroy run: transition to applying phase. Confirmable rest states:
		// `planned` (no post-plan tasks) and `post_plan_completed` (post-plan task stage passed -
		// tfe_workspace_run treats `planned` as pending when a post-plan stage exists).
		confirmable := confirmableRunStatuses
		// A run whose apply was lost with its launcher is re-queued here, by a person, and never on
		// its own (#933, decision 16): it goes back to its apply phase, unclaimed, and its saved plan
		// is applied as a new attempt, unless the state moved since the plan was made.
		lostApply := planRun.Status == models.RunStatusErrored && planRun.ErrorMessage == repository.LostDuringApply
		// No apply starts on a locked workspace, and the run keeps waiting for its confirmation. A lock
		// taken after this check still holds the apply back when a launcher claims it.
		if workspace.Locked && (lostApply || runIsConfirmable(planRun)) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Workspace is locked. Unlock the workspace to apply this run.")
			return
		}
		if lostApply {
			ok, err := h.runRepo.WithContext(c.Request.Context()).RequeueLostApply(planRun.ID)
			if errors.Is(err, repository.ErrStateGenerationMoved) {
				// The run page reads the code to ask for a new plan instead of a re-queue.
				jsonapi.WriteCodedError(c, http.StatusConflict, "saved_plan_stale", "Saved Plan State Changed", repository.StalePlanRefusal)
				return
			}
			if err != nil {
				if apierror.StateMutationConflict(c, err) {
					return
				}
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to re-queue the lost apply")
				return
			}
			if !ok {
				jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The run's lost apply was already re-queued.")
				return
			}
			if planRun, err = h.runRepo.GetByID(planRun.ID); err != nil {
				jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve updated run")
				return
			}
			jsonapi.WriteDocument(c, http.StatusAccepted, h.runResource(c, planRun, nil))
			return
		}
		if !runIsConfirmable(planRun) {
			// TFE: 409 "Run was not paused for confirmation; apply not allowed." A plan with no
			// changes is planned_and_finished and has nothing to apply.
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not paused for confirmation; apply not allowed.")
			return
		}

		// Run-task gate: with a pre_apply task stage, confirmation moves the run to
		// pre_apply_running - the orchestrator fires the stage's webhooks and the continuation
		// transitions to applying (setting apply_started_at and clearing the dispatch claim) only
		// after the stage passes. Without one, confirm goes straight to applying as before.
		hasPreApplyStage, tsErr := h.taskStageRepo.HasStage(planRun.ID, models.TaskStagePreApply)
		if tsErr != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check task stages")
			return
		}

		// Transition run to applying phase. Clear the dispatch claim (AUD-007/112) so the
		// orchestrator dispatches the apply exactly once - the plan phase set dispatched_at, and
		// the apply is a fresh dispatch that a runner must pick up.
		// AUD-140: guarded transition (conditional UPDATE from a confirmable status) instead of a
		// whole-record Save on the stale snapshot - otherwise a concurrent Discard/Cancel
		// that already moved the run to 'cancelled' would be resurrected into 'applying'.
		now := time.Now()
		target := models.RunStatusApplying
		fields := map[string]any{"apply_started_at": now, "dispatched_at": nil, "status_detail": "", "plan_expires_at": nil}
		if hasPreApplyStage {
			target = models.RunStatusPreApplyRunning
			// apply_started_at and the dispatch claim are written by the continuation when the
			// stage passes; the run is not dispatchable while its pre_apply tasks execute.
			fields = map[string]any{"status_detail": "", "plan_expires_at": nil}
		}
		ok, discardReason, err := h.runRepo.WithContext(c.Request.Context()).AdvanceWaitingPlan(
			planRun.ID,
			confirmable,
			target,
			fields,
		)
		if err != nil {
			if apierror.StateMutationConflict(c, err) {
				return
			}
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to transition run to applying phase")
			return
		}
		if !ok {
			if discardReason != "" {
				jsonapi.WriteError(c, http.StatusConflict, "Run was not paused for confirmation; apply not allowed.", discardReason)
				return
			}
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not paused for confirmation; apply not allowed.")
			return
		}

		// The orchestrator will automatically pick up runs in "applying" status and enqueue them
		// No manual enqueue needed - orchestrator polls for both "pending" and "applying" status runs

		// Reload run to ensure all fields are populated
		planRun, err = h.runRepo.GetByID(planRun.ID)
		if err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve updated run")
			return
		}

		// TFE returns 202 Accepted with the updated run
		jsonapi.WriteDocument(c, http.StatusAccepted, h.runResource(c, planRun, nil))
		return
	}

	// A plan-only run is never paused for confirmation.
	jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not paused for confirmation; apply not allowed.")
}

// ListByWorkspace lists runs for a workspace (by workspace ID)
// GET /api/v2/workspaces/:id/runs
func (h *RunHandlerV2) ListByWorkspace(c *gin.Context) {
	workspaceID := c.Param("id")
	if workspaceID == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid workspace ID")
		return
	}

	// AUD-010: a workspace's run history is a run read, so it takes the same
	// run-read permission authorizeRun enforces per run. JWT and session
	// identities bypass the org-resolution wall, so without this any
	// authenticated caller listed another tenant's runs by workspace ID.
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}
	allowed, err := h.rbacService.CheckRunPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID, "read")
	if err != nil || !allowed {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You do not have permission to read runs in this workspace", "Workspace not found")
		return
	}

	page, perPage := pagination.Parse(c, 20)
	if perPage > 100 {
		perPage = 100
	}
	offset := (page - 1) * perPage

	filter, ok := workspaceRunListFilter(c)
	if !ok {
		return
	}
	runs, total, err := h.runRepo.WithContext(c.Request.Context()).ListByWorkspaceFiltered(workspaceID, filter, perPage, offset)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list runs")
		return
	}

	// Format each run in TFE-compatible JSON:API format
	formattedRuns, err := h.runCollection(c, runs)
	if err != nil {
		apierror.Internal(c, "Could not read the run list", err)
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formattedRuns, runListMeta{
		PaginationMeta:      jsonapi.NewPaginationMeta(page, perPage, total),
		RunCreateAttributes: runCreateOptionalAttributes,
	})
}

// Cancel cancels a run (TFE-compatible)
// POST /api/v2/runs/:id/actions/cancel
func (h *RunHandlerV2) Cancel(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "apply")
	if !ok {
		return
	}

	// A queued, planning or applying run is canceled, and so is one waiting on its run tasks
	// (cancelableRunStatuses, what actions.is-cancelable reports); canceling also cancels its
	// non-terminal task stages and results. TFE answers 409 for any other run.
	cancellableStatuses := cancelableRunStatuses
	if !slices.Contains(cancellableStatuses, run.Status) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not planning or applying; cancel not allowed.")
		return
	}

	// AUD-140: guarded transition (conditional UPDATE on the current status)
	// instead of a whole-record Save on the stale snapshot loaded by authorizeRun.
	// A bare Save would clobber a runner completion that landed between the read
	// and the write (reverting an applied run to cancelled + wiping its terminal
	// columns). Mirrors ForceCancel.
	// The cancel frees the workspace in the same transaction (#933, D2), an interrupted apply once it
	// has reported.
	ok, err := h.runRepo.WithContext(c.Request.Context()).Cancel(run.ID, cancellableStatuses)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to cancel run")
		return
	}
	if !ok {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run is no longer in a cancellable state.")
		return
	}

	// TFE returns 202 Accepted for action endpoints (no body)
	// According to TFE API docs: https://developer.hashicorp.com/terraform/enterprise/api-docs/run
	c.Status(http.StatusAccepted)
}

// Discard discards a run (TFE-compatible)
// POST /api/v2/runs/:id/actions/discard
func (h *RunHandlerV2) Discard(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "apply")
	if !ok {
		return
	}

	// A run is discarded while it waits: queued, or with its plan waiting for a confirmation,
	// including while its post-plan tasks run or await an override (discardableRunStatuses, what
	// actions.is-discardable reports). TFE answers 409 for any other run.
	discardable := discardableRunStatuses
	if !slices.Contains(discardable, run.Status) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not paused for confirmation or priority; discard not allowed.")
		return
	}

	// AUD-140: guarded transition instead of a whole-record Save on the stale
	// snapshot - a Discard landing while the orchestrator advances a pending run
	// to planning/planned would otherwise clobber the runner's progress.
	now := time.Now()
	ok, err := h.runRepo.TransitionStatus(
		run.ID,
		discardable,
		models.RunStatusDiscarded,
		map[string]any{"completed_at": now, "status_detail": "Discarded by a user."},
	)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to discard run")
		return
	}
	if !ok {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run was not paused for confirmation or priority; discard not allowed.")
		return
	}

	// TFE returns 202 Accepted for action endpoints (no body)
	c.Status(http.StatusAccepted)
}

// ForceCancel forcefully cancels a run (TFE-compatible)
// POST /api/v2/runs/:id/actions/force-cancel
func (h *RunHandlerV2) ForceCancel(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "force-cancel")
	if !ok {
		return
	}

	// Force cancel terminates a run that is still in flight. AUD-031: the previous check required
	// the legacy status "running", which the lifecycle never sets, so this endpoint always 409'd
	// and was functionally dead. Accept the states a run can actually be in-flight in (pending
	// before dispatch, planning or applying). The transition is guarded
	// (AUD-017) so it cannot resurrect a run that has already reached a terminal state.
	//
	// A run that was canceled during its apply, and whose launcher has not reported, still holds its
	// workspace's state. Forcing that cancel gives the state up, in the same transaction.
	forced, err := h.runRepo.WithContext(c.Request.Context()).ForceCancel(run.ID)
	if err != nil {
		apierror.Internal(c, "Failed to force-cancel run", err)
		return
	}
	if !forced {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Run cannot be force-cancelled in current state")
		return
	}

	// TFE returns 202 Accepted for action endpoints (no body)
	c.Status(http.StatusAccepted)
}

// mayRemoveLock reports whether the caller may remove workspace's lock: their own with the lock
// permission, as Unlock allows, or anyone's with admin access, as ForceUnlock allows. holder is the
// only holder whose lock they may remove, nil for anyone's.
func (h *RunHandlerV2) mayRemoveLock(c *gin.Context, workspace *models.Workspace) (allowed bool, holder *repository.LockHolder, err error) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		return false, nil, err
	}
	ctx := c.Request.Context()
	if caller := lockHolder(c, user); caller.Holds(workspace) {
		allowed, err = h.rbacService.CheckWorkspaceLockingPermission(ctx, user.ID, workspace.ID, workspace.ProjectID)
		return allowed, &caller, err
	}
	allowed, err = h.rbacService.CheckWorkspaceAdminPermission(ctx, user.ID, workspace.ID, workspace.ProjectID)
	return allowed, nil, err
}

// ForceExecute forcefully executes a run (TFE-compatible)
// POST /api/v2/runs/:id/actions/force-execute
func (h *RunHandlerV2) ForceExecute(c *gin.Context) {
	run, ok := h.authorizeRun(c, c.Param("id"), "force-execute")
	if !ok {
		return
	}

	// Force execute can only be used on pending runs when workspace is locked
	if run.Status != models.RunStatusPending {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Run is not pending")
		return
	}

	// Check if workspace is locked by another run
	workspace, err := h.workspaceRepo.GetByID(run.WorkspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Workspace not found")
		return
	}

	if !workspace.Locked {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "Workspace is not locked")
		return
	}

	// The lock is a person's, so removing it takes what unlocking takes: holding it, or admin access
	// on the workspace for someone else's (#1450). Permission to apply runs is not enough.
	mayUnlock, holder, err := h.mayRemoveLock(c, workspace)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !mayUnlock {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "The workspace is locked by a different user or token. Force-executing this run removes that lock, which requires admin access to the workspace")
		return
	}
	unlocked, err := h.workspaceRepo.WithContext(c.Request.Context()).Unlock(workspace.ID, holder)
	if err == nil && !unlocked {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "The workspace's lock changed meanwhile")
		return
	}
	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to unlock workspace")
		return
	}

	// AUD-031: the run stays `pending` - unlocking the workspace is the whole action. The previous
	// code set the legacy status `running`, which the orchestrator's dispatch query (which lists
	// only `pending`/`applying`) never enqueues, so a force-executed run hung until the stuck-run
	// reaper killed it. Left `pending`, the orchestrator picks it up on its next tick.
	// Its dispatch claim is left alone: the unlock wakes the launchers, so one may have started it.

	// TFE returns 202 Accepted for action endpoints (no body)
	c.Status(http.StatusAccepted)
}

// authorizeOrgRunList resolves the :name organization for the org-scoped run listings and returns
// the workspaces whose runs the caller may read there: all when readAll, else readable, which may
// be empty. A run is read as a single read of it is (CheckRunPermission at "read"), so a listing
// never holds a run its caller could not open. JWT and session identities pass straight through
// the org-resolution wall, so the membership check here is the tenant boundary for them (AUD-010);
// API-key identities were authorized against this org by the wall (orgByName), and are not
// re-checked by their creator's membership, which would break an org-bound token once its creator
// leaves. Writes 401/403/404/500 and returns false when refused.
func (h *RunHandlerV2) authorizeOrgRunList(c *gin.Context) (org *models.Organization, readable repository.ReadScope, readAll, ok bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return nil, readable, false, false
	}
	org, err = h.orgRepo.GetByName(c.Param("name"))
	if err != nil {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Organization not found")
		return nil, readable, false, false
	}
	ctx := c.Request.Context()
	if _, isToken := c.Get("token_kind"); !isToken {
		inOrg, err := h.rbacService.UserInOrg(ctx, user.ID, org.ID)
		if err != nil || !inOrg {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You must be a member of this organization")
			return nil, readable, false, false
		}
	}
	// "View all workspaces", "manage all workspaces" and the owners team read every run.
	readAll, err = h.rbacService.CheckOrgReadWorkspaces(ctx, user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, readable, false, false
	}
	if readAll {
		return org, readable, true, true
	}
	readable, err = h.rbacService.WorkspaceReadScope(ctx, user.ID, org.ID, rbac.PermissionRunRead)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return nil, readable, false, false
	}
	return org, readable, false, true
}

// ListByOrganization lists runs for an organization (TFE-compatible)
// GET /api/v2/organizations/:name/runs
func (h *RunHandlerV2) ListByOrganization(c *gin.Context) {
	org, readable, readAll, ok := h.authorizeOrgRunList(c)
	if !ok {
		return
	}

	page, perPage := pagination.Parse(c, 20)
	if perPage > 100 {
		perPage = 100
	}
	offset := (page - 1) * perPage

	runRepo := h.runRepo.WithContext(c.Request.Context())
	var runs []models.Run
	var total int64
	var err error
	if readAll {
		runs, total, err = runRepo.ListByOrganization(org.ID, perPage, offset)
	} else {
		runs, total, err = runRepo.ListReadableByOrganization(readable, perPage, offset)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to list runs")
		return
	}

	// Format each run in TFE-compatible JSON:API format
	formattedRuns, err := h.runCollection(c, runs)
	if err != nil {
		apierror.Internal(c, "Could not read the run list", err)
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formattedRuns, jsonapi.NewPaginationMeta(page, perPage, total))
}

// GetQueue returns the run queue for an organization (TFE-compatible)
// GET /api/v2/organizations/:name/runs/queue
func (h *RunHandlerV2) GetQueue(c *gin.Context) {
	org, readable, readAll, ok := h.authorizeOrgRunList(c)
	if !ok {
		return
	}

	// A top-N view of the queue, not a pageable collection: the caller gets the oldest `limit`
	// and there is no page 2. The pagination block is still honest about that - one page of
	// `limit`, and a total-count describing the whole queue - which is what tells an operator
	// whether they are seeing all of it. Reporting a total equal to the rows returned would be
	// the lie that made the inventory-sources listing worse than a plain truncation (#761).
	// For a caller who reads only some workspaces, the queue and its total are of those.
	limit := 50 // Default limit for queue
	var runs []models.Run
	var total int64
	var err error
	if readAll {
		runs, total, err = h.runRepo.ListQueued(org.ID, limit)
	} else {
		runs, total, err = h.runRepo.ListReadableQueued(readable, limit)
	}
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to get run queue")
		return
	}

	// Format each run in TFE-compatible JSON:API format
	formattedRuns, err := h.runCollection(c, runs)
	if err != nil {
		apierror.Internal(c, "Could not read the run queue", err)
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, formattedRuns, jsonapi.NewPaginationMeta(1, limit, total))
}

// sameRunConfiguration reports whether an existing run plans the configuration a new run asks
// for. A new run that names or resolved a configuration version matches a run of that version.
// One without (a VCS-backed workspace's run, which gets a version fetched from the branch head)
// matches a run whose version can apply: never a destroy preview of a speculative upload.
func sameRunConfiguration(versions *repository.ConfigurationVersionRepository, existing *models.Run, configVersionID *string) bool {
	if configVersionID != nil {
		return existing.ConfigurationVersionID != nil && *existing.ConfigurationVersionID == *configVersionID
	}
	if existing.ConfigurationVersionID == nil {
		return true
	}
	cv, err := versions.GetByIDForWorkspace(*existing.ConfigurationVersionID, existing.WorkspaceID)
	return err == nil && !cv.Speculative
}

// AutoCancelSupersededSpeculativeRuns is tfservice.AutoCancelSupersededSpeculativeRuns.
func AutoCancelSupersededSpeculativeRuns(runRepo *repository.RunRepository, versionRepo *repository.ConfigurationVersionRepository, workspaceID, sourceBranch string, prNumber int) {
	tfservice.AutoCancelSupersededSpeculativeRuns(runRepo, versionRepo, workspaceID, sourceBranch, prNumber)
}

func (h *RunHandlerV2) SetStateService(s *state.Service) { h.stateService = s }

// linkPreparation adds the relationship to the preparation of the run's configuration version. It answers
// a failure itself and reports whether the response can be written.
func (h *RunHandlerV2) linkPreparation(c *gin.Context, run *models.Run, res *jsonapi.Resource[RunAttributes]) bool {
	relationships, ok := res.Relationships.(RunRelationships)
	if !ok || h.preparations == nil || run.ConfigurationVersionID == nil {
		return true
	}
	p, err := h.preparations.GetByConfigurationVersion(c.Request.Context(), *run.ConfigurationVersionID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return true
	}
	if err != nil {
		jsonapi.WriteErrorNoDetail(c, http.StatusInternalServerError, "Internal Server Error")
		return false
	}
	link := jsonapi.ToOne(p.ID, "preparations")
	relationships.Preparation = &link
	res.Relationships = relationships
	return true
}
