// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/capturemanifest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/core/models"
)

// Typed workspace wire shapes (#760). The workspace attribute block is the most
// conditional-heavy in the API: which members appear depends on VCS wiring, locking state,
// agent pools and StackWeaver extensions, and every conditional below reproduces exactly what
// the map-based builder emitted - a pointer/omitempty field per conditional `m["k"] = v`.

// VCSRepoRequest represents the TFE-compatible vcs-repo nested attribute
type VCSRepoRequest struct {
	Identifier        string  `json:"identifier,omitempty"`
	Branch            *string `json:"branch,omitempty"`
	OAuthTokenID      string  `json:"oauth-token-id,omitempty"` //nolint:gosec // G117: reference ID, not a secret
	GHAInstallationID string  `json:"github-app-installation-id,omitempty"`
	// IngressSubmodules is a pointer as in go-tfe: an update without it keeps the stored value.
	IngressSubmodules *bool   `json:"ingress-submodules,omitempty"`
	TagsRegex         *string `json:"tags-regex,omitempty"`
}

// WorkspaceVCSUpdateAttributes distinguishes omitted repository settings from explicit clears.
type WorkspaceVCSUpdateAttributes struct {
	VCSRepositoryID jsonapi.NotNull[string]          `json:"vcs-repository-id,omitempty"`
	VCSConnectionID jsonapi.Nullable[uuid.UUID]      `json:"vcs-connection-id,omitempty"`
	VCSProvider     *string                          `json:"vcs-provider,omitempty"`
	VCSRepository   *string                          `json:"vcs-repository,omitempty"`
	VCSBranch       *string                          `json:"vcs-branch,omitempty"`
	VCSRepo         jsonapi.Nullable[VCSRepoRequest] `json:"vcs-repo,omitempty"`
}

// WorkspaceVCSRepo mirrors go-tfe's VCSRepo struct: every member always present, plain types.
type WorkspaceVCSRepo struct {
	Identifier              string `json:"identifier"`
	DisplayIdentifier       string `json:"display-identifier"`
	Branch                  string `json:"branch"`
	IngressSubmodules       bool   `json:"ingress-submodules"`
	ServiceProvider         string `json:"service-provider"`
	TagsRegex               string `json:"tags-regex"`
	RepositoryHTTPURL       string `json:"repository-http-url"`
	WebhookURL              string `json:"webhook-url"`
	Tags                    bool   `json:"tags"`
	GithubAppInstallationID string `json:"github-app-installation-id"`
	OAuthTokenID            string `json:"oauth-token-id"`
}

// WorkspaceActions is the static actions block.
type WorkspaceActions struct {
	IsDestroyable bool `json:"is-destroyable"`
}

// WorkspacePermissions is the static permission surface. can-force-delete is load-bearing:
// terraform-provider-tfe uses its presence to decide whether the backend supports safe-delete,
// and without it `terraform destroy` refuses unless force_delete=true. SafeDeleteByID is real,
// so the capability is advertised.
type WorkspacePermissions struct {
	CanManageTeamAccess bool `json:"can-manage-team-access"`
	CanUpdate           bool `json:"can-update"`
	CanDestroy          bool `json:"can-destroy"`
	CanQueueApply       bool `json:"can-queue-apply"`
	CanQueueDestroy     bool `json:"can-queue-destroy"`
	CanQueueRun         bool `json:"can-queue-run"`
	CanUpdateVariable   bool `json:"can-update-variable"`
	CanLock             bool `json:"can-lock"`
	CanUnlock           bool `json:"can-unlock"`
	CanForceUnlock      bool `json:"can-force-unlock"`
	CanMove             bool `json:"can-move"`
	CanReadSettings     bool `json:"can-read-settings"`
	CanForceDelete      bool `json:"can-force-delete"`
}

// WorkspaceSettingOverwrites reports which settings the workspace defines itself versus
// inheriting from org/project defaults.
type WorkspaceSettingOverwrites struct {
	ExecutionMode bool `json:"execution-mode"`
	AgentPool     bool `json:"agent-pool"`
}

// WorkspaceSettingOverwritesRequest is the setting-overwrites object of a create or update
// request, as go-tfe's WorkspaceSettingOverwritesOptions sends it: each key is optional.
type WorkspaceSettingOverwritesRequest struct {
	ExecutionMode *bool `json:"execution-mode,omitempty"`
	AgentPool     *bool `json:"agent-pool,omitempty"`
}

// WorkspaceAttributes is the TFE workspaces attribute block plus the StackWeaver extensions
// the frontend reads (TFE clients ignore unknown members).
//
// Presence rules preserved from the map builder: VCSRepo and LockedReason are always-present
// pointers (JSON null when unset); SourceName, SourceURL, RunTimeout, VCSConnectionID,
// VCSAccountName, AgentPoolName and LockedAt appear only when set.
type WorkspaceAttributes struct {
	vcsbinding.Attributes
	Name                    string            `json:"name"`
	TerraformVersion        string            `json:"terraform-version"`
	WorkingDirectory        string            `json:"working-directory"`
	AutoApply               bool              `json:"auto-apply"`
	AutoApplyPolicy         string            `json:"auto-apply-policy"`
	PlanExpiryHours         int               `json:"plan-expiry-hours"`
	AutoQueueRuns           bool              `json:"auto-queue-runs"`
	QueueAllRuns            bool              `json:"queue-all-runs"`
	SpeculativeEnabled      bool              `json:"speculative-enabled"`
	AllowDestroyPlan        bool              `json:"allow-destroy-plan"`
	ExecutionMode           string            `json:"execution-mode"`
	StatePublicationProfile string            `json:"state-publication-profile,omitempty"`
	AgentPoolID             *string           `json:"agent-pool-id"`
	Locked                  bool              `json:"locked"`
	CreatedAt               string            `json:"created-at"`
	UpdatedAt               string            `json:"updated-at"`
	Description             string            `json:"description"`
	VCSRepo                 *WorkspaceVCSRepo `json:"vcs-repo"`

	Actions                     WorkspaceActions `json:"actions"`
	AutoApplyRunTrigger         bool             `json:"auto-apply-run-trigger"`
	AutoDestroyAt               *string          `json:"auto-destroy-at"`
	AutoDestroyActivityDuration *string          `json:"auto-destroy-activity-duration"`
	AssessmentsEnabled          bool             `json:"assessments-enabled"`
	// LastAssessmentResultAt is when the current assessment result finished (#1387). Reads set it;
	// a write response, and a workspace never assessed, omit it.
	LastAssessmentResultAt     *string  `json:"last-assessment-result-at,omitempty"`
	ForceDelete                bool     `json:"force-delete"`
	Environment                string   `json:"environment"`
	FileTriggersEnabled        bool     `json:"file-triggers-enabled"`
	GlobalRemoteState          bool     `json:"global-remote-state"`
	ResourceCount              int      `json:"resource-count"`
	SourceName                 string   `json:"source-name,omitempty"`
	SourceURL                  string   `json:"source-url,omitempty"`
	Source                     string   `json:"source"`
	StructuredRunOutputEnabled bool     `json:"structured-run-output-enabled"`
	TriggerPrefixes            []string `json:"trigger-prefixes"`
	TriggerPatterns            []string `json:"trigger-patterns"`
	TagNames                   []string `json:"tag-names"`
	LatestChangeAt             string   `json:"latest-change-at"`
	LockedReason               *string  `json:"locked-reason"`
	Operations                 bool     `json:"operations"`

	Permissions       WorkspacePermissions       `json:"permissions"`
	RunTimeout        int                        `json:"run-timeout,omitempty"`
	ProviderLockMode  string                     `json:"provider-lock-mode"`
	RunImageID        *string                    `json:"run-image-id"`
	IdentityBindingID *string                    `json:"identity-binding-id"`
	SettingOverwrites WorkspaceSettingOverwrites `json:"setting-overwrites"`
	// ExecutionOverwritten is the same flag as a StackWeaver extension. The frontend reads its
	// presence to know the API honours setting-overwrites, which an earlier API only derived from
	// the execution mode.
	ExecutionOverwritten *bool  `json:"execution-overwritten,omitempty"`
	VCSConnectionID      string `json:"vcs-connection-id,omitempty"`
	VCSAccountName       string `json:"vcs-account-name,omitempty"`
	VCSBranch            string `json:"vcs-branch"`
	AgentPoolName        string `json:"agent-pool-name,omitempty"`
	LockedAt             string `json:"locked-at,omitempty"`
	// EndingApply is present on a single workspace whose last apply is over while it may still be at work.
	EndingApply *WorkspaceEndingApply `json:"ending-apply,omitempty" doc:"The run that is over while its apply may still be at work and keeps the workspace busy. Omitted when there is none, and always in a list."`
}

// WorkspaceEndingApply is the ended run that keeps its workspace busy (repository.EndedApplyHold).
type WorkspaceEndingApply struct {
	RunID               string  `json:"run-id"`
	LauncherSilentSince *string `json:"launcher-silent-since,omitempty" format:"date-time" doc:"Last sign of the run's launcher, when that launcher was lost."`
	BlockedUntil        *string `json:"blocked-until,omitempty" format:"date-time" doc:"When the workspace is free at the latest. Omitted while an online launcher is still to confirm that the apply stopped, and with recovery-required."`
	RecoveryRequired    bool    `json:"recovery-required,omitempty" doc:"True when the state of a protected apply has to be recovered first. Neither time nor a force-cancel frees the workspace then."`
}

// WorkspaceRelationships: pointers throughout because the list handler decorates a formatted
// workspace with current-run and effective-tag-bindings after the base builder runs - the
// typed equivalent of the map mutation it used to do. AgentPool is always present ({"data":
// null} when unpooled, per go-tfe / tfe_workspace_settings).
type WorkspaceRelationships struct {
	Organization         *jsonapi.Relationship     `json:"organization,omitempty"`
	Project              *jsonapi.Relationship     `json:"project,omitempty"`
	AgentPool            *jsonapi.Relationship     `json:"agent-pool,omitempty"`
	LockedBy             *jsonapi.Relationship     `json:"locked-by,omitempty"`
	CurrentRun           *jsonapi.Relationship     `json:"current-run,omitempty"`
	TagBindings          *jsonapi.ManyRelationship `json:"tag-bindings,omitempty"`
	EffectiveTagBindings *jsonapi.ManyRelationship `json:"effective-tag-bindings,omitempty"`
	// SSHKey is TFE's ssh-key relationship, present only while a key is assigned.
	SSHKey *jsonapi.Relationship `json:"ssh-key,omitempty"`
	// CurrentAssessmentResult is the latest finished assessment, {"data": null} without one; reads set
	// it (#1387).
	CurrentAssessmentResult *jsonapi.Relationship `json:"current-assessment-result,omitempty"`
	// Outputs is set only on a read that asks for include=outputs.
	Outputs *jsonapi.ManyRelationship `json:"outputs,omitempty"`
}

// WorkspaceIdentityAttributes is all a caller sees of a workspace when it may read the outputs and
// not the workspace.
type WorkspaceIdentityAttributes struct {
	Name string `json:"name"`
}

// WorkspaceResource is a workspace with mutable relationships, so list handlers can decorate.
type WorkspaceResource struct {
	ID            string                  `json:"id"`
	Type          string                  `json:"type"`
	Attributes    WorkspaceAttributes     `json:"attributes"`
	Relationships *WorkspaceRelationships `json:"relationships"`
}

// IncludedRunActions is the single-member actions block of a sideloaded run: whether it waits for
// a confirmation, as the full run resource's actions.is-confirmable reports it.
type IncludedRunActions struct {
	IsConfirmable bool `json:"is-confirmable"`
}

// IncludedRunAttributes is the lightweight run the workspace list sideloads for its cards.
type IncludedRunAttributes struct {
	Status      string             `json:"status"`
	Operation   string             `json:"operation"`
	IsDestroy   bool               `json:"is-destroy"`
	PlanOnly    bool               `json:"plan-only"`
	CreatedAt   string             `json:"created-at"`
	UpdatedAt   string             `json:"updated-at"`
	HasChanges  bool               `json:"has-changes"`
	Actions     IncludedRunActions `json:"actions"`
	CompletedAt string             `json:"completed-at,omitempty"`
}

// IncludedRunRelationships points a sideloaded run at its workspace.
type IncludedRunRelationships struct {
	Workspace jsonapi.Relationship `json:"workspace"`
}

// TagBindingAttributes is the key/value payload of a (effective-)tag-bindings resource.
type TagBindingAttributes struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// tagBindingID reproduces the fallback the map builders used: a binding without an ID is
// identified by its key.
func tagBindingID(b *models.TagBinding) string {
	if b.ID != "" {
		return b.ID
	}
	return b.Key
}

// WorkspaceTagsRequest accepts flat tag names or resource IDs from go-tfe.
type WorkspaceTagsRequest struct {
	Data []struct {
		ID         string `json:"id,omitempty"`
		Type       string `json:"type"`
		Attributes struct {
			Name string `json:"name"`
		} `json:"attributes,omitempty"`
	} `json:"data"`
}

// Names reads and validates the flat tag names in a create or add request.
func (r *WorkspaceTagsRequest) Names(c *gin.Context, pointer string) ([]string, bool) {
	if r == nil {
		return nil, true
	}
	if r.Data == nil {
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Tag", jsonapi.PointedDetail{
			Detail: "Supply a list of tags.", Pointer: pointer,
		})
		return nil, false
	}
	names := make([]string, len(r.Data))
	for i, tag := range r.Data {
		names[i] = strings.TrimSpace(tag.Attributes.Name)
	}
	return names, !flatTagNamesRefused(c, names, pointer)
}

func flatTagNamesRefused(c *gin.Context, names []string, pointer string) bool {
	bindings := make([]models.TagBinding, len(names))
	for i, name := range names {
		bindings[i].Key = name
	}
	return apierror.TagBindingsRefused(c, bindings, pointer)
}

// EffectiveTagBindingResource keeps the inheritance marker in both the relationship and the link
// read by go-tfe v1.
func EffectiveTagBindingResource(b models.TagBinding, id string) jsonapi.Resource[TagBindingAttributes] {
	resource := jsonapi.Resource[TagBindingAttributes]{
		Type: "effective-tag-bindings", ID: id,
		Attributes: TagBindingAttributes{Key: b.Key, Value: b.Value},
	}
	if b.ProjectID != nil {
		path := "/api/v2/projects/" + b.ProjectID.String()
		resource.Links = map[string]string{"inherited-from": path}
		project := jsonapi.ToOne(b.ProjectID.String(), "projects")
		project.Links = jsonapi.RelatedLink{Related: path}
		resource.Relationships = map[string]jsonapi.Relationship{"inherited-from": project}
	}
	return resource
}

// Typed run wire shapes (#760).

// RunStatusTimestamps is the run's status-timestamps block: a member for each status the run has
// entered, named after it (go-tfe RunStatusTimestamps), built by runStatusTimestamps.
type RunStatusTimestamps struct {
	PlanQueueableAt      string `json:"plan-queueable-at,omitempty"`
	PlanningAt           string `json:"planning-at,omitempty"`
	PlannedAt            string `json:"planned-at,omitempty"`
	PlannedAndSavedAt    string `json:"planned-and-saved-at,omitempty"`
	PlannedAndFinishedAt string `json:"planned-and-finished-at,omitempty"`
	ApplyingAt           string `json:"applying-at,omitempty"`
	AppliedAt            string `json:"applied-at,omitempty"`
	ErroredAt            string `json:"errored-at,omitempty"`
	CanceledAt           string `json:"canceled-at,omitempty"`
	ForceCanceledAt      string `json:"force-canceled-at,omitempty"`
	DiscardedAt          string `json:"discarded-at,omitempty"`
}

// RunActions is the run's actions block: which run actions its status accepts (runActions). The
// action endpoints check the same status lists.
type RunActions struct {
	IsCancelable      bool `json:"is-cancelable"`
	IsConfirmable     bool `json:"is-confirmable"`
	IsDiscardable     bool `json:"is-discardable"`
	IsForceCancelable bool `json:"is-force-cancelable"`
}

// RunPermissions is the per-run permission block: what the caller may do to the run, whatever
// its status (TFE reports `can-force-cancel: true` beside `is-force-cancelable: false`).
type RunPermissions struct {
	CanApply        bool `json:"can-apply"`
	CanCancel       bool `json:"can-cancel"`
	CanDiscard      bool `json:"can-discard"`
	CanForceExecute bool `json:"can-force-execute"`
	CanForceCancel  bool `json:"can-force-cancel"`
}

// RunAttributes is the TFE runs attribute block plus StackWeaver's configuration-version
// context and runner extensions. Presence rules preserved from the map builder: the commit,
// branch, PR, timestamp, error and runner members appear only when set.
type RunAttributes struct {
	Status            string              `json:"status"`
	StatusDetail      string              `json:"status-detail"`
	PlanExpiresAt     *string             `json:"plan-expires-at"`
	EngineVersion     *string             `json:"engine-version"`
	Operation         string              `json:"operation"`
	IsDestroy         bool                `json:"is-destroy"`
	PlanOnly          bool                `json:"plan-only"`
	SavePlan          bool                `json:"save-plan"`
	Message           string              `json:"message"`
	AutoApply         bool                `json:"auto-apply"`
	AllowEmptyApply   bool                `json:"allow-empty-apply"`
	Refresh           bool                `json:"refresh"`
	RefreshOnly       bool                `json:"refresh-only"`
	TargetAddrs       []string            `json:"target-addrs"`
	ReplaceAddrs      []string            `json:"replace-addrs"`
	AddressesRedacted bool                `json:"addresses-redacted,omitempty"`
	Variables         *[]RunVariable      `json:"variables,omitempty"`
	PositionInQueue   int                 `json:"position-in-queue"`
	CanceledAt        *string             `json:"canceled-at"`
	Source            string              `json:"source"`
	CreatedAt         string              `json:"created-at"`
	UpdatedAt         string              `json:"updated-at"`
	StatusTimestamps  RunStatusTimestamps `json:"status-timestamps"`
	HasChanges        bool                `json:"has-changes"`
	Actions           RunActions          `json:"actions"`
	Permissions       RunPermissions      `json:"permissions"`

	ConfigurationVersionSource string `json:"configuration-version-source,omitempty"`
	CommitHash                 string `json:"commit-hash,omitempty"`
	Committer                  string `json:"committer,omitempty"`
	PRNumber                   int    `json:"pr-number,omitempty"`
	SourceBranch               string `json:"source-branch,omitempty"`
	SourceRepository           string `json:"source-repository,omitempty"`
	SourceVCSProvider          string `json:"source-vcs-provider,omitempty"`
	SourceVCSAccountName       string `json:"source-vcs-account-name,omitempty"`

	StartedAt    string `json:"started-at,omitempty"`
	CompletedAt  string `json:"completed-at,omitempty"`
	ErrorMessage string `json:"error-message,omitempty"`

	AgentPoolID   string `json:"agent-pool-id,omitempty"`
	AgentPoolName string `json:"agent-pool-name,omitempty"`
	RunnerID      string `json:"runner-id,omitempty"`
	RunnerName    string `json:"runner-name,omitempty"`
}

// RunRelationships: workspace always; the rest appear per operation and phase, preserved from
// the map builder (plan/apply ids equal the run id by design).
type RunRelationships struct {
	TaskStages           *jsonapi.ManyRelationship `json:"task-stages,omitempty"`
	Workspace            jsonapi.Relationship      `json:"workspace"`
	ConfigurationVersion *jsonapi.Relationship     `json:"configuration-version,omitempty"`
	Plan                 *jsonapi.Relationship     `json:"plan,omitempty"`
	Apply                *jsonapi.Relationship     `json:"apply,omitempty"`
	Preparation          *jsonapi.Relationship     `json:"preparation,omitempty"`
}

// PhaseStatusTimestamps is the shared status-timestamps block of a plan or apply resource;
// every member conditional per the phase's state machine.
type PhaseStatusTimestamps struct {
	PendingAt       string `json:"pending-at,omitempty"`
	QueuedAt        string `json:"queued-at,omitempty"`
	StartedAt       string `json:"started-at,omitempty"`
	FinishedAt      string `json:"finished-at,omitempty"`
	ErroredAt       string `json:"errored-at,omitempty"`
	CanceledAt      string `json:"canceled-at,omitempty"`
	ForceCanceledAt string `json:"force-canceled-at,omitempty"`
}

// ExecutionDetails is the single-member execution mode block of a plan or apply.
type ExecutionDetails struct {
	Mode string `json:"mode"`
}

// PlanAttributes is the TFE plans attribute block. PlanJSON carries the raw plan output for
// the frontend when present (json.RawMessage: stored as JSON, forwarded verbatim).
type PlanAttributes struct {
	ExecutionDetails       ExecutionDetails      `json:"execution-details"`
	GeneratedConfiguration bool                  `json:"generated-configuration"`
	HasChanges             bool                  `json:"has-changes"`
	ResourceAdditions      int                   `json:"resource-additions"`
	ResourceChanges        int                   `json:"resource-changes"`
	ResourceDestructions   int                   `json:"resource-destructions"`
	ResourceImports        int                   `json:"resource-imports"`
	Status                 string                `json:"status"`
	StatusTimestamps       PhaseStatusTimestamps `json:"status-timestamps"`
	PlanJSON               models.PlanOutput     `json:"plan-json,omitempty"`
	LogReadURL             string                `json:"log-read-url"`
}

// ApplyResourceState is one applied resource in the StackWeaver apply-resources extension.
type ApplyResourceState struct {
	Address       string `json:"address"`
	Status        string `json:"status"`
	Action        string `json:"action"`
	ResourceID    string `json:"resource_id,omitempty"`
	CreatedAt     string `json:"created_at,omitempty"`
	ErrorMessage  string `json:"error_message,omitempty"`
	Details       string `json:"details,omitempty"`
	ResourceIndex *int   `json:"resource_index,omitempty"`
}

// ApplyAttributes is the TFE applies attribute block plus the apply-resources extension.
type ApplyAttributes struct {
	ExecutionDetails     ExecutionDetails      `json:"execution-details"`
	Status               string                `json:"status"`
	StatusTimestamps     PhaseStatusTimestamps `json:"status-timestamps"`
	ResourceAdditions    int                   `json:"resource-additions"`
	ResourceChanges      int                   `json:"resource-changes"`
	ResourceDestructions int                   `json:"resource-destructions"`
	ResourceImports      int                   `json:"resource-imports"`
	ApplyResources       []ApplyResourceState  `json:"apply-resources,omitempty"`
	LogReadURL           string                `json:"log-read-url"`
}

// PhaseRelationships is the plans/applies relationship block: an always-empty state-versions
// linkage, per the TFE spec (state versions are linked separately).
type PhaseRelationships struct {
	StateVersions jsonapi.ManyRelationship `json:"state-versions"`
}

// PlanLinks carries the plan's absolute self and json-output URLs.
type PlanLinks struct {
	Self       string `json:"self"`
	JSONOutput string `json:"json-output"`
}

// ConfigurationVersionAttributes is the TFE configuration-versions attribute block. UpdatedAt
// is a conditional member: the create response omits it (the row was just born), the read
// paths emit it - preserved from the map builders.
type ConfigurationVersionAttributes struct {
	Status        models.ConfigurationVersionStatus `json:"status"`
	UploadURL     string                            `json:"upload-url"`
	Source        string                            `json:"source"`
	AutoQueueRuns bool                              `json:"auto-queue-runs"`
	Speculative   bool                              `json:"speculative"`
	Provisional   bool                              `json:"provisional"`
	CreatedAt     string                            `json:"created-at"`
	UpdatedAt     string                            `json:"updated-at,omitempty"`
	// The submodules and Git LFS pointers of the capture that filled the version (#1628, D7). TFE has
	// no such attributes, and its clients ignore them.
	capturemanifest.Members
}

// StateVersionAttributes are TFE's state-versions attributes, spelled as go-tfe decodes them into
// a StateVersion (state-version is the workspace's version number, vcs-commit-sha the commit), plus
// the committer Stackweaver records beside them.
type StateVersionAttributes struct {
	HostedStateDownloadURL string `json:"hosted-state-download-url"`
	Serial                 *int   `json:"serial"`
	Lineage                string `json:"lineage"`
	CreatedAt              string `json:"created-at"`
	Status                 string `json:"status"`
	Size                   int64  `json:"size"`
	ResourcesProcessed     bool   `json:"resources-processed"`
	StateVersion           int    `json:"state-version"`
	VCSCommitSHA           string `json:"vcs-commit-sha"`
	Committer              string `json:"committer,omitempty"`
}

// StateVersionRelationships are the workspace, the run that wrote the version (when one did) and
// its materialized outputs.
type StateVersionRelationships struct {
	Workspace jsonapi.Relationship      `json:"workspace"`
	Run       *jsonapi.Relationship     `json:"run,omitempty"`
	Outputs   *jsonapi.ManyRelationship `json:"outputs,omitempty"`
}

// WorkspaceOnlyRelationships is the single-relationship block many TFE resources share.
type WorkspaceOnlyRelationships struct {
	Workspace jsonapi.Relationship `json:"workspace"`
}

// UploadLink is the configuration-version links object.
type UploadLink struct {
	Upload string `json:"upload"`
}

// configurationVersionResource assembles the shared shape; updatedAt empty reproduces the
// create response's narrower attribute set.
func configurationVersionResource(id string, attrs ConfigurationVersionAttributes, workspaceID, uploadURL string) jsonapi.Resource[ConfigurationVersionAttributes] {
	return jsonapi.Resource[ConfigurationVersionAttributes]{
		ID:            id,
		Type:          "configuration-versions",
		Attributes:    attrs,
		Relationships: WorkspaceOnlyRelationships{Workspace: jsonapi.ToOne(workspaceID, "workspaces")},
		Links:         UploadLink{Upload: uploadURL},
	}
}

// StateVersionResourceAttributes is one materialized resource row of a state version.
type StateVersionResourceAttributes struct {
	Address       string `json:"address"`
	Mode          string `json:"mode"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Module        string `json:"module"`
	InstanceCount int    `json:"instance-count"`
	// StateVersionID is the state version that holds the resource, for a request to remove it.
	StateVersionID string `json:"state-version-id"`
}

// StateVersionOutputAttributes is one materialized output. Value carries the JSON shape Terraform produced. Type is TFE's short name (outputShortType), which
// go-tfe decodes into a string; DetailedType is the full type as the state file records it, which
// the CLI needs to rebuild the value. Both appear only when the state recorded a type, except that a
// sensitive output whose value is withheld always has the DetailedType "dynamic".
type StateVersionOutputAttributes struct {
	Name         string `json:"name"`
	Value        any    `json:"value"`
	Sensitive    bool   `json:"sensitive"`
	Type         string `json:"type,omitempty"`
	DetailedType any    `json:"detailed-type,omitempty"`
}

// WorkspaceOutputAttributes is one output sideloaded on a workspace read with include=outputs.
type WorkspaceOutputAttributes struct {
	Name       string `json:"name"`
	Sensitive  bool   `json:"sensitive"`
	OutputType string `json:"output-type,omitempty"`
	Value      any    `json:"value"`
}

// TaskPhaseTimestamps is the shared status-timestamps of task stages and results.
type TaskPhaseTimestamps struct {
	RunningAt  string `json:"running-at,omitempty"`
	PassedAt   string `json:"passed-at,omitempty"`
	FailedAt   string `json:"failed-at,omitempty"`
	ErroredAt  string `json:"errored-at,omitempty"`
	CanceledAt string `json:"canceled-at,omitempty"`
}

// TaskStagePermissions reflect the CALLER's apply permission; can-override-policy stays false
// (policy evaluations: feature we don't have, documented divergence).
type TaskStagePermissions struct {
	CanOverridePolicy bool `json:"can-override-policy"`
	CanOverrideTasks  bool `json:"can-override-tasks"`
	CanOverride       bool `json:"can-override"`
}

// TaskStageActions reports whether the stage actually awaits an override.
type TaskStageActions struct {
	IsOverridable bool `json:"is-overridable"`
}

// TaskStageAttributes is the task-stages attribute block.
type TaskStageAttributes struct {
	Stage            string               `json:"stage"`
	Status           string               `json:"status"`
	StatusTimestamps TaskPhaseTimestamps  `json:"status-timestamps"`
	CreatedAt        string               `json:"created-at"`
	UpdatedAt        string               `json:"updated-at"`
	Permissions      TaskStagePermissions `json:"permissions"`
	Actions          TaskStageActions     `json:"actions"`
}

// TaskStageRelationships: policy-evaluations is emitted empty on purpose (no subsystem).
type TaskStageRelationships struct {
	Run               jsonapi.Relationship     `json:"run"`
	TaskResults       jsonapi.ManyRelationship `json:"task-results"`
	PolicyEvaluations jsonapi.ManyRelationship `json:"policy-evaluations"`
}

// TaskResultAttributes is the task-results attribute block.
type TaskResultAttributes struct {
	Status                        string              `json:"status"`
	Message                       string              `json:"message"`
	URL                           string              `json:"url"`
	StatusTimestamps              TaskPhaseTimestamps `json:"status-timestamps"`
	TaskID                        string              `json:"task-id"`
	TaskName                      string              `json:"task-name"`
	TaskURL                       string              `json:"task-url"`
	WorkspaceTaskID               string              `json:"workspace-task-id"`
	WorkspaceTaskEnforcementLevel string              `json:"workspace-task-enforcement-level"`
	CreatedAt                     string              `json:"created-at"`
	UpdatedAt                     string              `json:"updated-at"`
}

// TaskResultRelationships carries the stage relation under BOTH spellings: go-tfe v1 decodes
// `task_stage` with an underscore while TFE's v2 OpenAPI spec hyphenates, so both are emitted
// to satisfy either reader - preserved from the map builder.
type TaskResultRelationships struct {
	TaskStageUnderscore jsonapi.Relationship `json:"task_stage"`
	TaskStage           jsonapi.Relationship `json:"task-stage"`
}

// TaskResultOutcomeAttributes: Tags is the service's own label payload, stored and forwarded
// verbatim (models.JSONB) - not ours to type.
type TaskResultOutcomeAttributes struct {
	OutcomeID   string       `json:"outcome-id"`
	Description string       `json:"description"`
	Body        string       `json:"body"`
	URL         string       `json:"url"`
	Tags        models.JSONB `json:"tags"`
	CreatedAt   string       `json:"created-at"`
	UpdatedAt   string       `json:"updated-at"`
}

// TaskResultOutcomeRelationships points an outcome at its result.
type TaskResultOutcomeRelationships struct {
	TaskResult jsonapi.Relationship `json:"task-result"`
}

// WorkspaceTaskAttributes: BOTH stage (deprecated, = stages[0]) and stages are emitted - the
// provider stores both and go-tfe decodes both.
type WorkspaceTaskAttributes struct {
	EnforcementLevel string             `json:"enforcement-level"`
	Stage            string             `json:"stage"`
	Stages           models.StringArray `json:"stages"`
	CreatedAt        string             `json:"created-at"`
	UpdatedAt        string             `json:"updated-at"`
}

// WorkspaceTaskRelationships is the fixed task/workspace pair of a workspace-tasks resource.
type WorkspaceTaskRelationships struct {
	Task      jsonapi.Relationship `json:"task"`
	Workspace jsonapi.Relationship `json:"workspace"`
}

// RunTaskGlobalConfiguration is ALWAYS present with a boolean enabled - go-tfe only parses
// the sub-object when that key is a JSON bool, and
// tfe_organization_run_task_global_settings errors on a task without it.
type RunTaskGlobalConfiguration struct {
	Enabled          bool               `json:"enabled"`
	Stages           models.StringArray `json:"stages"`
	EnforcementLevel string             `json:"enforcement-level"`
}

// RunTaskAttributes is the TFE tasks attribute block (hmac-key is write-only and never here).
type RunTaskAttributes struct {
	Name                string                     `json:"name"`
	URL                 string                     `json:"url"`
	Description         string                     `json:"description"`
	Category            string                     `json:"category"`
	Enabled             bool                       `json:"enabled"`
	GlobalConfiguration RunTaskGlobalConfiguration `json:"global-configuration"`
	CreatedAt           string                     `json:"created-at"`
	UpdatedAt           string                     `json:"updated-at"`
}

// RunTaskRelationships: the organization plus the task's workspace attachments.
type RunTaskRelationships struct {
	Organization   jsonapi.Relationship     `json:"organization"`
	WorkspaceTasks jsonapi.ManyRelationship `json:"workspace-tasks"`
}

// ChangeRequestAttributes: archived-by/archived-at are null while the request is open,
// matching TFE. workspace-name and created-by are Stackweaver extras (TFE exposes neither).
type ChangeRequestAttributes struct {
	Subject       string  `json:"subject"`
	Message       string  `json:"message"`
	ArchivedBy    *string `json:"archived-by"`
	ArchivedAt    *string `json:"archived-at"`
	CreatedBy     string  `json:"created-by"`
	CreatedAt     string  `json:"created-at"`
	UpdatedAt     string  `json:"updated-at"`
	WorkspaceName string  `json:"workspace-name,omitempty"`
	// Set for open requests in the workspace list, using the caller's archive permission.
	CanArchive *bool `json:"can-archive,omitempty"`
}

// WorkspaceOnlyRelationshipsWS is the single workspace relationship block.
type WorkspaceOnlyRelationshipsWS struct {
	Workspace jsonapi.Relationship `json:"workspace"`
}

// BulkActionInputs echoes the subject/message the bulk filing carried.
type BulkActionInputs struct {
	Subject string `json:"subject"`
	Message string `json:"message"`
}

// BulkActionAttributes is the bulk-filing acknowledgment (snake_case, no id on the wire).
type BulkActionAttributes struct {
	OrganizationID string             `json:"organization_id"`
	ActionType     string             `json:"action_type"`
	ActionInputs   BulkActionInputs   `json:"action_inputs"`
	CreatedBy      jsonapi.ResourceID `json:"created_by"`
}

// BulkActionDocument has no id member, so it cannot use jsonapi.Resource.
type BulkActionDocument struct {
	Type       string               `json:"type"`
	Attributes BulkActionAttributes `json:"attributes"`
}

// NotificationConfigAttributes is the TFE notification-configurations attribute block (the
// token is write-only and never here).
type NotificationConfigAttributes struct {
	Name            string   `json:"name"`
	DestinationType string   `json:"destination-type"`
	URL             string   `json:"url"`
	Enabled         bool     `json:"enabled"`
	Triggers        []string `json:"triggers"`
	EmailAddresses  []string `json:"email-addresses"`
	CreatedAt       string   `json:"created-at"`
	UpdatedAt       string   `json:"updated-at"`
}

// NotificationConfigRelationships: subscribable is polymorphic (workspace, project or team)
// and a raw pointer - an unhandled scope emits null rather than being omitted.
type NotificationConfigRelationships struct {
	Subscribable *jsonapi.Relationship `json:"subscribable"`
}
