// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/capturemanifest"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/placement"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// Typed Ansible job wire shapes (#760).

// JobAttributes: the always-null and conditionally-set members mirror the map builder exactly.
// SliceGroupID, RunnerID, StartedAt and FinishedAt are pointers because the old map emitted
// them as null until set - present either way.
type JobAttributes struct {
	Name    string                `json:"name"`
	JobType models.AnsibleJobType `json:"job-type"`
	// PlaybookName is the name of the playbook the job ran, recorded at launch. It stays when the
	// playbook is deleted and the playbook relationship is gone; empty for ad hoc jobs.
	PlaybookName string `json:"playbook-name"`
	// SourceCommit is the commit of the playbook snapshot the job is bound to; empty until it is bound,
	// for ad hoc jobs and for jobs from before it was recorded.
	SourceCommit string `json:"source-commit" doc:"The commit of the playbook snapshot the job is bound to: the one published when it was launched, or the one its own capture stored. Empty until the job is bound, for an ad hoc job, and for a job from before it was recorded. It says what the job was given, not that the job ran: a job that was canceled or refused before its play started still names it."`
	// SourceMode is the playbook source mode the job was launched with: the launch's own, or else the
	// playbook's.
	SourceMode string `json:"source-mode" doc:"The playbook source mode the job was launched with: the launch's own, or else the playbook's. cached runs the playbook's snapshot, or a capture of the branch when there was none; fresh runs a capture of the branch, requested with the job or already in progress then, or the snapshot while it is within the playbook's update-cache-timeout. source-commit is the commit in every case. Empty for a playbook that is not from a repository, for an ad hoc job, and for a job that a required inventory refresh stopped at launch."`
	// SourceVCSProvider, SourceRepository and SourceVCSAccount name the provider, repository and
	// connection account the source commit came from, recorded with it; empty when it is.
	SourceVCSProvider string                  `json:"source-vcs-provider"`
	SourceRepository  string                  `json:"source-repository"`
	SourceVCSAccount  string                  `json:"source-vcs-account"`
	Status            models.AnsibleJobStatus `json:"status"`
	ExtraVars         models.JobExtraVars     `json:"extra-vars"`
	// ExtraVarsWithheld is true when ExtraVars leaves out variables because they came, or for an older
	// job may have come, from a variable set the caller may not read.
	ExtraVarsWithheld bool    `json:"extra-vars-withheld"`
	Limit             string  `json:"limit"`
	Tags              string  `json:"tags"`
	SkipTags          string  `json:"skip-tags"`
	Verbosity         int     `json:"verbosity"`
	Forks             int     `json:"forks"`
	BecomeEnabled     bool    `json:"become-enabled"`
	SliceNumber       int     `json:"slice-number"`
	SliceCount        int     `json:"slice-count"`
	SliceGroupID      *string `json:"slice-group-id"`
	CallbackAddress   string  `json:"callback-address" doc:"The address of the host whose provisioning callback started the job. Empty for a job that no callback started."`
	RunnerID          *string `json:"runner-id"`
	CheckMode         bool    `json:"check-mode" doc:"The mode that was requested: true for a check job and for an ad hoc command launched in check mode, also while the job is pending and when it was refused. It does not say that no host was changed: a module that ignores check mode can change hosts."`
	DiffMode          bool    `json:"diff-mode"`
	AnsibleVersion    string  `json:"ansible-version"`
	ExitCode          *int    `json:"exit-code"`
	ErrorMessage      string  `json:"error-message"`
	// TimeoutSeconds is the time limit that applies to the job, from its start to its end: the one it was
	// launched with, or the operator's maximum when that is lower by the time the job starts.
	TimeoutSeconds int `json:"timeout-seconds"`
	// TimeoutLevel is where that limit was set: job-template, project, organization, deployment, or
	// maximum when the operator's maximum reduced it. Empty for a caller who may not read the setting.
	TimeoutLevel string `json:"timeout-level"`
	// TimedOut is true for a job stopped because its limit ran out. TimeoutPhase then says what had
	// run that long, the whole job or its play; it is empty otherwise.
	TimedOut         bool                   `json:"timed-out"`
	TimeoutPhase     models.JobTimeoutPhase `json:"timeout-phase"`
	StartedAt        *string                `json:"started-at"`
	FinishedAt       *string                `json:"finished-at"`
	HostsTotal       int                    `json:"hosts-total"`
	HostsOk          int                    `json:"hosts-ok"`
	HostsChanged     int                    `json:"hosts-changed"`
	HostsFailed      int                    `json:"hosts-failed"`
	HostsUnreachable int                    `json:"hosts-unreachable"`
	HostsSkipped     int                    `json:"hosts-skipped"`
	HostsRescued     int                    `json:"hosts-rescued"`
	HostsIgnored     int                    `json:"hosts-ignored"`
	HasWarnings      bool                   `json:"has-warnings"`
	WarningsCount    int                    `json:"warnings-count"`
	// ScheduledFor is the slot the schedule that started the job dispatched it for, null for Run
	// now; a job no schedule started is served without it (the Schedules spec, S2 and AC-06).
	ScheduledFor *ScheduledSlot `json:"scheduled-for,omitempty"`
	// LaunchType is the stored value, also when this release does not know it.
	LaunchType models.JobLaunchType `json:"launch-type" doc:"How the job was launched: manual (a launch through the API or the UI, a schedule's Run now included), relaunch, scheduled (a schedule's tick), workflow, webhook (a push), callback (a provisioning callback), or inventory-change (a commit changed the inventory). A client treats any other value as unknown."`
	CreatedAt  string               `json:"created-at"`
	UpdatedAt  string               `json:"updated-at"`

	// InventorySyncWarnings lists each update-on-launch source, the inventory's own repository file, and
	// a constructed inventory's rebuild, whose sync did not refresh the job's inventory; empty when
	// everything refreshed or nothing needed to. A job with entries may never have started: an inventory
	// that requires a refresh fails its jobs instead.
	InventorySyncWarnings []JobInventorySyncWarning `json:"inventory-sync-warnings"`

	// WaitingFor is what keeps the job from starting: inventory-refresh, playbook-capture,
	// template-job, template-disabled and launcher. The read of one job sets it, to an empty list when
	// the job waits for nothing; every other response leaves it out.
	WaitingFor *[]ansible.JobWait `json:"waiting-for,omitempty"`

	// Ad hoc jobs only (transient playbook generated by the runner).
	Module     string `json:"module,omitempty"`
	ModuleArgs string `json:"module-args,omitempty"`

	AgentPoolName string `json:"agent-pool-name,omitempty"`
	// AgentPoolSource is the setting the job's pool came from: job, template, project,
	// organization or hosted; empty for a job created before it was stored (#1376).
	AgentPoolSource models.AgentPoolSource `json:"agent-pool-source"`
	RunnerName      string                 `json:"runner-name,omitempty"`

	// Placement is where the job's latest attempt ran (#933, D4, AC77), read-only.
	Placement placement.Attributes `json:"placement"`
}

// JobDetailAttributes are the attributes of one job read on its own: those a list has, and what the
// job's play published.
type JobDetailAttributes struct {
	JobAttributes
	Artifacts        models.JobArtifacts `json:"artifacts" doc:"What the job's play published with set_stats for the whole run, by name, with every number as the play wrote it. Empty while the job runs, when its play published nothing, when nothing of what it published was kept and when the kept part is hidden (artifacts-hidden). With artifacts-dropped it holds the entries that were kept, if any. The marker _ansible_no_log is never in it. Only the read of one job has it."`
	ArtifactsHidden  bool                `json:"artifacts-hidden" doc:"Whether what the play published is not to be logged: the play marked it so with the key _ansible_no_log, or it holds a secret value the job was given. It is stored encrypted and not returned. In a workflow it can be passed to later nodes that may receive it."`
	ArtifactsDropped bool                `json:"artifacts-dropped" doc:"Whether the play published data that was not kept, because it is over 64 KiB, nested deeper than 16 levels, not acceptable, holds a secret value of the job in a name, or could not be stored. For a name, only the top-level members that hold it are left out, and the others are kept. The job's output says so."`
}

// ScheduledSlot is the scheduled-for value of a scheduled job or workflow run: the slot, or null for
// Run now. A pointer to it is nil when no schedule started the run, so the attribute is left out.
type ScheduledSlot struct{ At *string }

// MarshalJSON writes the slot, or null.
func (s ScheduledSlot) MarshalJSON() ([]byte, error) { return json.Marshal(s.At) }

// scheduledSlotOf is a run's scheduled-for: nil when no schedule started it.
func scheduledSlotOf(scheduleID *uuid.UUID, scheduledFor *time.Time) *ScheduledSlot {
	if scheduleID == nil {
		return nil
	}
	return &ScheduledSlot{At: jsonapi.FormatTimePtr(scheduledFor)}
}

// JobInventorySyncWarning is one entry of a job's inventory-sync-warnings: what did not refresh the
// job's inventory, when its sync failed and why, and when it last synced successfully (null when it
// never has). Kind is empty for an inventory source and "inventory_file" for the inventory's own
// repository file, which has an empty source-id. A job that ran used the hosts the inventory held; one its
// inventory's refresh requirement stopped never started.
type JobInventorySyncWarning struct {
	Kind                 string  `json:"kind" doc:"What was not refreshed: inventory_file for the inventory's own repository file, constructed_rebuild for a constructed inventory's rebuild, empty for an inventory source."`
	SourceID             string  `json:"source-id" doc:"The inventory source's identifier. Empty when kind is inventory_file or constructed_rebuild."`
	SourceName           string  `json:"source-name" doc:"The inventory source's name, the text inventory file when kind is inventory_file, or the text constructed inventory when kind is constructed_rebuild."`
	FailedAt             string  `json:"failed-at"`
	Error                string  `json:"error" doc:"Why, as one of these reasons: the sync failed; the sync was canceled; the sync did not finish within 30 minutes; the sync could not be requested; it has never synced. The sync's own error is in the inventory's sync history."`
	LastSuccessfulSyncAt *string `json:"last-successful-sync-at" doc:"Null when it never synced successfully."`
}

// JobRelationships: project and inventory always; the rest per the job's wiring.
type JobRelationships struct {
	Project     jsonapi.Relationship      `json:"project"`
	Inventory   jsonapi.Relationship      `json:"inventory"`
	Playbook    *jsonapi.Relationship     `json:"playbook,omitempty"`
	Template    *jsonapi.Relationship     `json:"template,omitempty"`
	Credentials *jsonapi.ManyRelationship `json:"credentials,omitempty"`
	CreatedBy   *jsonapi.Relationship     `json:"created-by,omitempty"`
	AgentPool   *jsonapi.Relationship     `json:"agent-pool,omitempty"`
	Runner      *jsonapi.Relationship     `json:"runner,omitempty"`
	// Schedule is the schedule that started the job, by cron or Run now; omitted otherwise. A
	// deleted schedule leaves its id here.
	Schedule *jsonapi.Relationship `json:"schedule,omitempty"`
	// InventorySync is the sync whose applied change started the job; omitted for any other launch.
	// A sync deleted with its inventory leaves its id here.
	InventorySync *jsonapi.Relationship `json:"inventory-sync,omitempty"`
	// WorkflowJob is the workflow run the job belongs to; omitted for any other job.
	WorkflowJob *jsonapi.Relationship `json:"workflow-job,omitempty"`
}

// EventAttributes is a full ansible-job-events resource. EventData is the runner's own payload,
// forwarded (or projected) verbatim: Stackweaver does not own Ansible's event schema, so it is
// deliberately a map - the same reasoning as the Zitadel passthroughs in #755.
type EventAttributes struct {
	Counter    int                 `json:"counter"`
	EventType  string              `json:"event-type"`
	EventData  models.JobExtraVars `json:"event-data"`
	Host       string              `json:"host"`
	Task       string              `json:"task"`
	Play       string              `json:"play"`
	Role       string              `json:"role"`
	Stdout     string              `json:"stdout"`
	Stderr     string              `json:"stderr"`
	TaskOutput string              `json:"task-output,omitempty"`
	Changed    bool                `json:"changed"`
	Failed     bool                `json:"failed"`
	Skipped    bool                `json:"skipped"`
	Timestamp  string              `json:"timestamp"`
	CreatedAt  string              `json:"created-at"`
	Summary    bool                `json:"summary,omitempty"`
}

// EventRelationships points an event at its job.
type EventRelationships struct {
	Job jsonapi.Relationship `json:"job"`
}

// Typed workflow wire shapes (#760). Nodes and edges ride INLINE as full resources inside the
// workflow's relationships on the show endpoint, so those members are typed as slices of the
// full resource rather than bare identifiers - preserved from the map-based decoration.

// WorkflowAttributes: the timestamps are written through jsonapi.FormatTime, UTC in whole
// seconds, like every other API timestamp.
type WorkflowAttributes struct {
	Name                 string `json:"name"`
	Description          string `json:"description"`
	AllowSimultaneous    bool   `json:"allow-simultaneous"`
	AskVariablesOnLaunch bool   `json:"ask-variables-on-launch"`
	AskInventoryOnLaunch bool   `json:"ask-inventory-on-launch"`
	AskLimitOnLaunch     bool   `json:"ask-limit-on-launch"`
	ExtraVars            string `json:"extra-vars"`
	Limit                string `json:"limit"`
	SurveyEnabled        bool   `json:"survey-enabled"`
	CreatedAt            string `json:"created-at"`
	UpdatedAt            string `json:"updated-at"`
	// GraphRevision and Permissions are on the show endpoint only.
	GraphRevision string               `json:"graph-revision,omitempty" doc:"Identifies the stored steps and links. A save of the whole graph sends it back."`
	Permissions   *WorkflowPermissions `json:"permissions,omitempty"`
}

// WorkflowPermissions is what the caller may do with the workflow in its project.
type WorkflowPermissions struct {
	CanUpdate bool `json:"can-update"`
	CanLaunch bool `json:"can-launch"`
}

// WorkflowNodesRelationship carries full node resources inline.
type WorkflowNodesRelationship struct {
	Data []jsonapi.Resource[WorkflowNodeAttributes] `json:"data"`
}

// WorkflowEdgesRelationship carries full edge resources inline.
type WorkflowEdgesRelationship struct {
	Data []jsonapi.Resource[WorkflowEdgeAttributes] `json:"data"`
}

// WorkflowRelationships: organization always; project/inventory per wiring; nodes/edges only
// on the show endpoint, added by the handler after the base builder.
type WorkflowRelationships struct {
	Organization jsonapi.Relationship       `json:"organization"`
	Project      *jsonapi.Relationship      `json:"project,omitempty"`
	Inventory    *jsonapi.Relationship      `json:"inventory,omitempty"`
	Nodes        *WorkflowNodesRelationship `json:"nodes,omitempty"`
	Edges        *WorkflowEdgesRelationship `json:"edges,omitempty"`
}

// WorkflowResource has mutable relationships so the show handler can attach nodes and edges.
type WorkflowResource struct {
	ID            string                 `json:"id"`
	Type          string                 `json:"type"`
	Attributes    WorkflowAttributes     `json:"attributes"`
	Relationships *WorkflowRelationships `json:"relationships"`
}

// WorkflowNodeAttributes: job-template-name appears only when the template is preloaded.
type WorkflowNodeAttributes struct {
	NodeType               string  `json:"node-type"`
	Identifier             string  `json:"identifier"`
	PositionX              float64 `json:"position-x"`
	PositionY              float64 `json:"position-y"`
	ExtraVars              string  `json:"extra-vars"`
	Limit                  string  `json:"limit"`
	Tags                   string  `json:"tags"`
	SkipTags               string  `json:"skip-tags"`
	Verbosity              int     `json:"verbosity"`
	AllParentsMustConverge bool    `json:"all-parents-must-converge"`
	ApprovalTimeout        int     `json:"approval-timeout"`
	ApprovalMessage        string  `json:"approval-message"`
	CreatedAt              string  `json:"created-at"`
	JobTemplateName        string  `json:"job-template-name,omitempty"`
	InventorySourceDeleted bool    `json:"inventory-source-deleted,omitempty" doc:"Present and true when the workflow is read and the inventory source the step names no longer exists."`
}

// WorkflowNodeRelationships: workflow always; the rest per the node's wiring.
type WorkflowNodeRelationships struct {
	Workflow    jsonapi.Relationship  `json:"workflow"`
	JobTemplate *jsonapi.Relationship `json:"job-template,omitempty"`
	Inventory   *jsonapi.Relationship `json:"inventory,omitempty"`
	Credential  *jsonapi.Relationship `json:"credential,omitempty"`
	// InventorySource is the source an inventory_sync node syncs (#1057).
	InventorySource *jsonapi.Relationship `json:"inventory-source,omitempty"`
}

// WorkflowEdgeAttributes is an edge's condition and creation time.
type WorkflowEdgeAttributes struct {
	Condition string `json:"condition"`
	CreatedAt string `json:"created-at"`
}

// WorkflowEdgeRelationships wires an edge between its nodes.
type WorkflowEdgeRelationships struct {
	Workflow   jsonapi.Relationship `json:"workflow"`
	SourceNode jsonapi.Relationship `json:"source-node"`
	TargetNode jsonapi.Relationship `json:"target-node"`
}

// PlaybookAttributes: LastSyncAt and CachedAt are pointers - the map emitted them as null
// until set, present either way.
type PlaybookAttributes struct {
	vcsbinding.Attributes
	Name           string `json:"name"`
	Description    string `json:"description"`
	VCSRepository  string `json:"vcs-repository"`
	VCSBranch      string `json:"vcs-branch"`
	VCSProvider    string `json:"vcs-provider"`
	VCSAccountName string `json:"vcs-account-name"`
	PlaybookPath   string `json:"playbook-path"`
	SourceMode     string `json:"source-mode"`
	// UpdateCacheTimeout is how old, in seconds, the snapshot may be for a fresh launch to run it.
	UpdateCacheTimeout int     `json:"update-cache-timeout"`
	LastSyncAt         *string `json:"last-sync-at"`
	LastSyncStatus     string  `json:"last-sync-status"`
	LastSyncCommit     string  `json:"last-sync-commit"`
	LastSyncError      string  `json:"last-sync-error"`
	SyncImagePull      string  `json:"sync-image-pull,omitempty" doc:"Image reference and reason while the playbook sync waits for its image."`
	CachedCommit       string  `json:"cached-commit"`
	// CachedCommitSubject and CachedCommitAuthor describe the published snapshot's commit: its
	// subject line and its author's name. Empty when the capture recorded neither.
	CachedCommitSubject string `json:"cached-commit-subject"`
	CachedCommitAuthor  string `json:"cached-commit-author"`
	// SnapshotCurrent is true when a published snapshot exists and was captured from the
	// playbook's current source, so cached-mode jobs reuse it.
	SnapshotCurrent bool    `json:"snapshot-current"`
	CachedAt        *string `json:"cached-at"`
	CachedSizeBytes int64   `json:"cached-size-bytes"`
	CreatedAt       string  `json:"created-at"`
	UpdatedAt       string  `json:"updated-at"`
}

// PlaybookRelationships: project always; vcs-connection when wired.
type PlaybookRelationships struct {
	Project       jsonapi.Relationship  `json:"project"`
	VCSConnection *jsonapi.Relationship `json:"vcs-connection,omitempty"`
}

// JobTemplateAttributes is the ansible-job-templates attribute block. `enabled` inverts the
// stored Disabled flag on the wire.
type JobTemplateAttributes struct {
	Name          string                `json:"name"`
	Description   string                `json:"description"`
	ExtraVars     models.ExtraVariables `json:"extra-vars"`
	Limit         string                `json:"limit"`
	Tags          string                `json:"tags"`
	SkipTags      string                `json:"skip-tags"`
	Verbosity     int                   `json:"verbosity"`
	Forks         int                   `json:"forks"`
	BecomeEnabled bool                  `json:"become-enabled"`
	DiffMode      bool                  `json:"diff-mode"`
	// JobType is how the template's jobs run, run or check, and the two ask-on-launch flags let a
	// launch choose another job type or diff mode (#1376).
	JobType             models.AnsibleJobType `json:"job-type"`
	AskJobTypeOnLaunch  bool                  `json:"ask-job-type-on-launch"`
	AskDiffModeOnLaunch bool                  `json:"ask-diff-mode-on-launch"`
	// The four flags that let a launch set its own variables, limit, tags and skip tags (#1118).
	AskVariablesOnLaunch bool `json:"ask-variables-on-launch"`
	AskLimitOnLaunch     bool `json:"ask-limit-on-launch"`
	AskTagsOnLaunch      bool `json:"ask-tags-on-launch"`
	AskSkipTagsOnLaunch  bool `json:"ask-skip-tags-on-launch"`
	// AskSourceModeOnLaunch lets a launch run its job with another source mode than the playbook's (#725).
	AskSourceModeOnLaunch bool `json:"ask-source-mode-on-launch"`
	// PlaybookSourceMode is the source mode a launch runs when it names none, the playbook's own. Null
	// when the playbook is not from a repository, so that a launch takes no source-mode. It is here
	// because a caller who may launch the template need not be able to read its playbook.
	PlaybookSourceMode *string `json:"playbook-source-mode"`
	ScheduleEnabled    bool    `json:"schedule-enabled"`
	ScheduleCron       string  `json:"schedule-cron"`
	Enabled            bool    `json:"enabled"`
	TimeoutSeconds     int     `json:"timeout-seconds"`
	RunImageID         *string `json:"run-image-id"`
	IdentityBindingID  *string `json:"identity-binding-id"`
	AllowSimultaneous  bool    `json:"allow-simultaneous"`
	RetentionDays      *int    `json:"retention-days"`
	JobSliceCount      int     `json:"job-slice-count"`
	AllowCallbacks     bool    `json:"allow-callbacks"`
	LaunchOnWebhook    bool    `json:"launch-on-webhook"`
	HostConfigKey      string  `json:"host-config-key"`
	HasHostConfigKey   bool    `json:"has-host-config-key" doc:"Whether a host config key is stored, including when the caller cannot see its value."`
	CreatedAt          string  `json:"created-at"`
	UpdatedAt          string  `json:"updated-at"`
	// LaunchOnInventoryChange launches the template once after a commit changed its VCS inventory.
	// InventoryChangeLaunchError is why the last such launch was refused, null when it was not.
	LaunchOnInventoryChange    bool                        `json:"launch-on-inventory-change"`
	InventoryChangeLaunchError *InventoryChangeLaunchError `json:"inventory-change-launch-error"`
	// RecentRuns is the template's eight newest runs, newest first, a sliced launch counted once.
	// Null for a caller who may read the template but not the jobs of its project.
	RecentRuns *[]TemplateRunAttributes `json:"recent-runs"`
}

// TemplateRunAttributes is one run of a job template: a job, or the slices of one sliced launch.
type TemplateRunAttributes struct {
	// ID is the run's first job.
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	CreatedAt  string  `json:"created-at"`
	FinishedAt *string `json:"finished-at"`
	JobCount   int     `json:"job-count"`
	// FailedJobID is a failed run's newest failed job (its failed slice); null otherwise.
	FailedJobID *string `json:"failed-job-id"`
}

// JobTemplateRelationships: the fixed trio plus optional credentials and agent pool.
type JobTemplateRelationships struct {
	Project     jsonapi.Relationship      `json:"project"`
	Playbook    jsonapi.Relationship      `json:"playbook"`
	Inventory   jsonapi.Relationship      `json:"inventory"`
	Credentials *jsonapi.ManyRelationship `json:"credentials,omitempty"`
	AgentPool   *jsonapi.Relationship     `json:"agent-pool,omitempty"`
}

// ScheduleAttributes: the trailing string members are omitempty because the map added them
// only when the underlying value was set - a formatted time or status is never the empty
// string, and run-count appeared only when > 0, which omitempty reproduces exactly.
type ScheduleAttributes struct {
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	ScheduleType   models.ScheduleType   `json:"schedule-type"`
	Status         models.ScheduleStatus `json:"status"`
	CronExpression string                `json:"cron-expression"`
	Timezone       string                `json:"timezone"`
	Config         models.ScheduleConfig `json:"config"`
	CreatedAt      string                `json:"created-at"`
	UpdatedAt      string                `json:"updated-at"`
	StartDateTime  string                `json:"start-date-time,omitempty"`
	EndDateTime    string                `json:"end-date-time,omitempty"`
	// MisfireGrace is how many seconds late the scheduler may reach an occurrence and still launch it;
	// a later one is skipped. 0 is no limit.
	MisfireGrace  int    `json:"misfire-grace"`
	NextRunAt     string `json:"next-run-at,omitempty"`
	LastRunAt     string `json:"last-run-at,omitempty"`
	LastRunStatus string `json:"last-run-status,omitempty"`
	// LastRunError holds the user-facing reason when the scheduler records a refused sync.
	LastRunError string `json:"last-run-error,omitempty"`
	// RunCount is left out of a workflow schedule whose runs are withheld, as RecentRuns is.
	RunCount int `json:"run-count,omitempty"`
	// LastSkippedAt and LastSkipReason are when and why the timer last skipped an occurrence: late,
	// previous_occurrence_queued or, for a workflow, queue_full. They are left out until one was
	// skipped, and of a workflow schedule for a caller who may not read the workflow's runs.
	LastSkippedAt  string `json:"last-skipped-at,omitempty"`
	LastSkipReason string `json:"last-skip-reason,omitempty"`
	// LastOccurrenceSkipped is whether the timer skipped the last occurrence it decided. A Run now does
	// not change it. It is left out of a workflow schedule as the last skip is.
	LastOccurrenceSkipped *bool `json:"last-occurrence-skipped,omitempty"`
	// InventoryID is the VCS inventory an inventory_sync schedule syncs (#1112).
	InventoryID string `json:"inventory-id,omitempty"`
	// RecentRuns, RecentRunsTruncated, RecentRunCounts and LatestFailure are the runs the schedule
	// created and the occurrences it skipped in the last 24 hours (the Schedules spec, S2): the newest
	// 100, whether more exist, the counts over all of them and the newest failure, null when none
	// failed. All four are left out of a workflow schedule for a caller who may not read the workflow's
	// runs, and for every caller once the workflow is deleted.
	RecentRuns          []ScheduleRunJSON      `json:"recent-runs,omitzero"`
	RecentRunsTruncated *bool                  `json:"recent-runs-truncated,omitempty"`
	RecentRunCounts     *ScheduleRunCountsJSON `json:"recent-run-counts,omitempty"`
	LatestFailure       *LatestFailureJSON     `json:"latest-failure,omitempty"`
	// LastRunFollowed is whether the last work item is one the schedule did not create: a sync it
	// followed, whatever its age.
	LastRunFollowed bool `json:"last-run-followed"`
}

// ScheduleRunJSON is one entry of a schedule's recent-runs: a run it created, or an occurrence it
// skipped, whose kind and status are skipped and whose created-at is when it was skipped.
type ScheduleRunJSON struct {
	Kind         string  `json:"kind"`
	ID           string  `json:"id"`
	Status       string  `json:"status"`
	CreatedAt    string  `json:"created-at"`
	ScheduledFor *string `json:"scheduled-for"`
	// StartedAt is null while the run waits in the queue.
	StartedAt  *string `json:"started-at"`
	FinishedAt *string `json:"finished-at"`
	// Reason is why an occurrence was skipped, on an entry of kind skipped only: late,
	// previous_occurrence_queued or queue_full.
	Reason string `json:"reason,omitempty"`
}

// ScheduleRunCountsJSON counts a schedule's recent runs by status, and its skipped occurrences.
type ScheduleRunCountsJSON struct {
	Pending    int `json:"pending"`
	Running    int `json:"running"`
	Successful int `json:"successful"`
	Failed     int `json:"failed"`
	Canceled   int `json:"canceled"`
	Skipped    int `json:"skipped"`
}

// ScheduleFailureJSON is a schedule's newest failed run in the window.
type ScheduleFailureJSON struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	CreatedAt string `json:"created-at"`
}

// LatestFailureJSON is a schedule's latest-failure value: the failure, or null when no run failed. A
// pointer to it is nil when the attribute is left out.
type LatestFailureJSON struct{ Failure *ScheduleFailureJSON }

// MarshalJSON writes the failure, or null.
func (l LatestFailureJSON) MarshalJSON() ([]byte, error) { return json.Marshal(l.Failure) }

// ScheduleRelationships: organization always; the target and tracking relations only when set.
type ScheduleRelationships struct {
	Organization    jsonapi.Relationship  `json:"organization"`
	JobTemplate     *jsonapi.Relationship `json:"job-template,omitempty"`
	InventorySource *jsonapi.Relationship `json:"inventory-source,omitempty"`
	Playbook        *jsonapi.Relationship `json:"playbook,omitempty"`
	Workflow        *jsonapi.Relationship `json:"workflow,omitempty"`
	Inventory       *jsonapi.Relationship `json:"inventory,omitempty"`
	LastJob         *jsonapi.Relationship `json:"last-job,omitempty"`
	// LastWorkItem is the sync work item the last run of an inventory_source schedule requested.
	LastWorkItem *jsonapi.Relationship `json:"last-work-item,omitempty"`
	// LastWorkflowJob is the workflow run the last run of a workflow schedule started, its data null
	// when that run started none. It is on every workflow schedule whose workflow's runs the caller
	// may read, and on no other schedule.
	LastWorkflowJob *jsonapi.Relationship `json:"last-workflow-job,omitempty"`
	CreatedBy       *jsonapi.Relationship `json:"created-by,omitempty"`
}

// WorkflowJobAttributes: StartedAt/FinishedAt are raw pointers (null until set), as the map
// emitted them.
type WorkflowJobAttributes struct {
	Name       string  `json:"name"`
	Status     string  `json:"status"`
	StartedAt  *string `json:"started-at"`
	FinishedAt *string `json:"finished-at"`
	CreatedAt  string  `json:"created-at"`
	// ScheduledFor is the slot the schedule that started the run started it for, null for Run now; a
	// run no schedule started is served without it.
	ScheduledFor *ScheduledSlot `json:"scheduled-for,omitempty"`
	// ExtraVars are the variables the run holds: LaunchExtraVars, which its launch submitted, over the
	// workflow's own at that time. Both are left out for a caller who may not read the workflow, and
	// LaunchExtraVars is null on a run launched before it was stored.
	ExtraVars       json.RawMessage `json:"extra-vars,omitempty"`
	LaunchExtraVars json.RawMessage `json:"launch-extra-vars,omitempty"`
	Limit           string          `json:"limit"`
	// LaunchedBy and CanceledBy are names of users: null when there is none, or the user was deleted.
	LaunchedBy        *string `json:"launched-by"`
	CancelRequestedAt *string `json:"cancel-requested-at"`
	CanceledBy        *string `json:"canceled-by"`
	// Permissions is what the caller may do to the run in the state it is in.
	Permissions WorkflowJobPermissions `json:"permissions"`
}

// WorkflowJobPermissions is what the caller may do to a workflow run now.
type WorkflowJobPermissions struct {
	CanCancel   bool `json:"can-cancel"`
	CanRelaunch bool `json:"can-relaunch"`
	// CanApprove is whether the caller may approve and deny the approval steps the run waits for.
	CanApprove bool `json:"can-approve"`
}

// WorkflowJobRelationships: the schedule only on a run a schedule started, for a caller who may read
// schedules. The schedule may be deleted since. Inventory and RelaunchedFrom name nothing on a run
// without them.
type WorkflowJobRelationships struct {
	Workflow       jsonapi.Relationship  `json:"workflow"`
	Schedule       *jsonapi.Relationship `json:"schedule,omitempty"`
	Inventory      jsonapi.Relationship  `json:"inventory"`
	RelaunchedFrom jsonapi.Relationship  `json:"relaunched-from"`
}

// WorkflowNodeJobAttributes is one node of a workflow run.
type WorkflowNodeJobAttributes struct {
	Status     models.WorkflowNodeJobStatus `json:"status"`
	NodeType   models.WorkflowNodeType      `json:"node-type"`
	Identifier string                       `json:"identifier"`
	StartedAt  *string                      `json:"started-at"`
	FinishedAt *string                      `json:"finished-at"`
	Denied     bool                         `json:"denied"`
	// StatusReason says why the step ended as it did where its status does not; empty otherwise.
	StatusReason string `json:"status-reason"`
	// ApprovalMessage is what the workflow asks the approver of an approval step to check, as it was when
	// the run was launched.
	ApprovalMessage string `json:"approval-message"`
	// SyncStatus is the status of the work item an inventory_sync step requested, which waits for a
	// launcher while the step is running. Null on any other step, and once the work item is gone.
	SyncStatus *string `json:"sync-status"`
	// The names a reader of the workflow may see, who may not be allowed to read the jobs: never a value.
	ReceivedArtifactNames []string                      `json:"received-artifact-names" doc:"The names of the values the launch of the node's job accepted of what the jobs of earlier nodes published with set_stats. A priority variable set can still replace one. Never a value, nor the name of a value published as not to be logged."`
	WithheldArtifactNames []models.WithheldArtifactName `json:"withheld-artifact-names" doc:"The names of the values earlier nodes published that the node's job was not given, each with the reason: other-project (published by a job of another project), not-prompted (the job template does not prompt for variables), launch-rule (a launch may not set such a variable) or too-large (together the values are over 256 KiB, on an approval or an inventory sync too, which then passes none of them on). A client treats any other reason as unknown. At most 100 entries, sorted by name, and a name of more than 256 bytes is cut."`
	OmittedArtifactCount  int                           `json:"omitted-artifact-count" doc:"How many plain values the node's job was not given that no entry of withheld-artifact-names stands for. An entry stands for the values with its name and its reason, so a listed name can have values counted here for another reason. A name that several other projects published counts once for each of them."`
	HiddenArtifactCount   int                           `json:"hidden-artifact-count" doc:"How many more values, published as not to be logged, the node's job was given or not given. Their names are not returned."`
}

// WorkflowNodeJobRelationships are a step's links. Node is always there, with null data once the node was
// deleted; the others only when there is something to link.
type WorkflowNodeJobRelationships struct {
	Node        jsonapi.Relationship  `json:"node"`
	Job         *jsonapi.Relationship `json:"job,omitempty"`
	JobTemplate *jsonapi.Relationship `json:"job-template,omitempty"`
	// WorkItem is the sync work item an inventory_sync node requested.
	WorkItem *jsonapi.Relationship `json:"work-item,omitempty"`
	// Inventory is the one that work item syncs, whose sync history holds its output and its error.
	Inventory *jsonapi.Relationship `json:"inventory,omitempty"`
}

// GroupAttributes is the ansible-groups attribute block.
type GroupAttributes struct {
	Name        string                    `json:"name"`
	Description string                    `json:"description"`
	Variables   models.InventoryVariables `json:"variables"`
	// SyncedVariables are what the inventory's syncs set on the group (#1478): read-only, and always
	// present, so an empty object is never mistaken for an older API.
	SyncedVariables models.InventoryVariables `json:"synced-variables"`
	// The two display attributes hold the text of each variable, as on HostAttributes.
	VariablesDisplay       map[string]string `json:"variables-display"`
	SyncedVariablesDisplay map[string]string `json:"synced-variables-display"`
	CreatedAt              string            `json:"created-at"`
	UpdatedAt              string            `json:"updated-at"`
}

// GroupRelationships: hosts and children are always emitted, [] when empty. Parent and children
// include the nesting the syncs report; parent is left out for a group they nest under several.
type GroupRelationships struct {
	Inventory jsonapi.Relationship     `json:"inventory"`
	Hosts     jsonapi.ManyRelationship `json:"hosts"`
	Children  jsonapi.ManyRelationship `json:"children"`
	Parent    *jsonapi.Relationship    `json:"parent,omitempty"`
}

// NotificationTemplateAttributes: config is the decoded stored blob (channel-specific keys
// are not ours to type); the secret is write-only and surfaces only as has-secret.
type NotificationTemplateAttributes struct {
	Name             string                  `json:"name"`
	Description      string                  `json:"description"`
	NotificationType models.NotificationType `json:"notification-type"`
	Config           map[string]interface{}  `json:"config"`
	ConfigWithheld   bool                    `json:"config-withheld" doc:"True when access restrictions withhold any part of the stored config from this response."`
	HasSecret        bool                    `json:"has-secret"`
	CreatedAt        string                  `json:"created-at"`
}

// NotificationAttachmentAttributes: the template name rides along only when the relation
// was preloaded.
type NotificationAttachmentAttributes struct {
	OnStarted                bool   `json:"on-started"`
	OnSuccess                bool   `json:"on-success"`
	OnFailure                bool   `json:"on-failure"`
	NotificationTemplateName string `json:"notification-template-name,omitempty"`
}

// NotificationAttachmentRelationships: the template always; exactly one of the two targets.
type NotificationAttachmentRelationships struct {
	NotificationTemplate jsonapi.Relationship  `json:"notification-template"`
	JobTemplate          *jsonapi.Relationship `json:"job-template,omitempty"`
	Workflow             *jsonapi.Relationship `json:"workflow,omitempty"`
}

// ConstructedInputEntry is one ordered input of a constructed inventory. Not a JSON:API
// resource identifier - the member is name, not type, and the frontend reads it that way.
type ConstructedInputEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// InventoryAttributes is the inventories attribute block. The VCS members appear only when set.
type InventoryAttributes struct {
	vcsbinding.Attributes
	VCSProvider    string `json:"vcs-provider,omitempty"`
	VCSAccountName string `json:"vcs-account-name,omitempty"`
	// SyncSchedulable is whether an inventory_sync schedule may target the inventory
	// (ansible.InventorySyncReady); always present, so false is never mistaken for an older API.
	SyncSchedulable bool                      `json:"sync-schedulable"`
	Name            string                    `json:"name"`
	Description     string                    `json:"description"`
	InventoryType   models.InventoryType      `json:"inventory-type"`
	Source          string                    `json:"source"`
	Variables       models.InventoryVariables `json:"variables"`
	// SyncedVariables are what the inventory's syncs set on all, as on GroupAttributes.
	SyncedVariables         models.InventoryVariables `json:"synced-variables"`
	VariablesDisplay        map[string]string         `json:"variables-display"`
	SyncedVariablesDisplay  map[string]string         `json:"synced-variables-display"`
	LastSyncAt              *string                   `json:"last-sync-at"`
	LastSyncStatus          string                    `json:"last-sync-status"`
	LastSyncError           string                    `json:"last-sync-error"`
	LastSyncHostsDiscovered int                       `json:"last-sync-hosts-discovered"`
	LastSyncLog             string                    `json:"last-sync-log"`
	SourceVars              string                    `json:"source-vars"`
	ConstructedLimit        string                    `json:"constructed-limit"`
	ConstructedCacheTimeout int                       `json:"constructed-cache-timeout"`
	CreatedAt               string                    `json:"created-at"`
	UpdatedAt               string                    `json:"updated-at"`
	VCSConnectionID         string                    `json:"vcs-connection-id,omitempty"`
	VCSRepository           string                    `json:"vcs-repository,omitempty"`
	VCSBranch               string                    `json:"vcs-branch,omitempty"`
	InventoryPath           string                    `json:"inventory-path,omitempty"`
	// IdentityBindingID is the identity binding a VCS inventory's file syncs use, null to inherit
	// from the project and organization (#1113, D1).
	IdentityBindingID *string `json:"identity-binding-id"`
	// CredentialName names the inventory's credential to a caller who may not read credentials,
	// empty when it has none.
	CredentialName string `json:"credential-name" doc:"The name of the inventory's credential, or an empty string when it has none."`
	// UpdateOnLaunch and UpdateCacheTimeout are a VCS inventory's launch refresh, false and 0 for
	// every other type; always present, so false is never mistaken for an older API.
	UpdateOnLaunch     bool `json:"update-on-launch"`
	UpdateCacheTimeout int  `json:"update-cache-timeout"`
	// RequireRefresh makes the inventory's jobs fail when a refresh before them did not succeed;
	// always present, like the two above.
	RequireRefresh bool `json:"require-refresh"`
	// InputInventories is decorated post-hoc on the detail route for constructed
	// inventories, so it is a slice pointer: absent everywhere else, present (even empty)
	// once set.
	InputInventories *[]ConstructedInputEntry `json:"input-inventories,omitempty"`
}

// InventoryRelationships is what an inventory names. VCSConnection appears only when set.
type InventoryRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
	// Project is always present: the inventory's project, or null for one without a project, so a
	// client can tell that from an API that does not report it (#1340).
	Project       jsonapi.Relationship  `json:"project"`
	VCSConnection *jsonapi.Relationship `json:"vcs-connection,omitempty"`
	// Credential is always present: the cloud credential a VCS inventory's file sync uses, or null, so
	// a client can tell none from an API that does not know it (#1320).
	Credential jsonapi.Relationship `json:"credential"`
}

// HostAttributes is the ansible-hosts attribute block.
type HostAttributes struct {
	Name             string                    `json:"name"`
	Description      string                    `json:"description"`
	Hostname         string                    `json:"hostname"`
	Port             *int                      `json:"port"`
	Variables        models.InventoryVariables `json:"variables"`
	VariablesDisplay map[string]string         `json:"variables-display"`
	Enabled          bool                      `json:"enabled"`
	CreatedAt        string                    `json:"created-at"`
	UpdatedAt        string                    `json:"updated-at"`
}

// HostRelationships: groups is always emitted, [] when the host is ungrouped. EnabledBySource is the
// inventory source whose enabled variable last set the host's enabled state, with null data when
// none did.
type HostRelationships struct {
	Inventory       jsonapi.Relationship     `json:"inventory"`
	Groups          jsonapi.ManyRelationship `json:"groups"`
	EnabledBySource jsonapi.Relationship     `json:"enabled-by-source"`
}

// InventorySourceAttributes is the inventory-sources attribute block.
type InventorySourceAttributes struct {
	Name               string                       `json:"name"`
	Description        string                       `json:"description"`
	SourceType         string                       `json:"source-type"`
	Config             models.InventorySourceConfig `json:"config"`
	UpdateOnLaunch     bool                         `json:"update-on-launch"`
	UpdateCacheTimeout int                          `json:"update-cache-timeout"`
	Overwrite          bool                         `json:"overwrite"`
	OverwriteVars      bool                         `json:"overwrite-vars"`
	Verbosity          int                          `json:"verbosity"`
	// SyncTimeout is the source's sync time limit in seconds; 0 defers to the project, the
	// organization and the deployment (#933, D0).
	SyncTimeout             int     `json:"sync-timeout"`
	RunImageID              *string `json:"run-image-id"`
	IdentityBindingID       *string `json:"identity-binding-id"`
	GroupByInstanceID       bool    `json:"group-by-instance-id"`
	GroupByRegion           bool    `json:"group-by-region"`
	GroupByAvailabilityZone bool    `json:"group-by-availability-zone"`
	GroupByTag              string  `json:"group-by-tag"`
	HostnameVar             string  `json:"hostname-var"`
	InstanceFilters         string  `json:"instance-filters"`
	EnabledVar              string  `json:"enabled-var"`
	EnabledValue            string  `json:"enabled-value"`
	Status                  string  `json:"status"`
	LastSyncAt              *string `json:"last-sync-at"`
	LastSyncError           string  `json:"last-sync-error"`
	LastSyncLog             string  `json:"last-sync-log"`
	HostsCount              int     `json:"hosts-count"`
	Enabled                 bool    `json:"enabled"`
	CreatedAt               string  `json:"created-at"`
	UpdatedAt               string  `json:"updated-at"`
}

// InventorySourceRelationships: the inventory always, the cloud credential when bound.
type InventorySourceRelationships struct {
	Inventory  jsonapi.Relationship  `json:"inventory"`
	Credential *jsonapi.Relationship `json:"credential,omitempty"`
}

// InventorySyncAttributes: source-name rides along when the relation was preloaded, and
// output only on detail fetches - both omitempty, matching the conditional map members.
type InventorySyncAttributes struct {
	ImagePull        string  `json:"image-pull,omitempty" doc:"Image reference and reason when this sync waits for its image or fails because it could not pull it."`
	Status           string  `json:"status"`
	TriggeredBy      string  `json:"triggered-by"`
	HostsDiscovered  int     `json:"hosts-discovered"`
	GroupsDiscovered int     `json:"groups-discovered"`
	Error            string  `json:"error"`
	StartedAt        *string `json:"started-at"`
	FinishedAt       *string `json:"finished-at"`
	CreatedAt        string  `json:"created-at"`
	SourceName       string  `json:"source-name,omitempty"`
	// Commit is the commit an applied file sync of a VCS inventory brought; empty for any other sync.
	Commit string `json:"commit"`
	// Output is a pointer so the detail route emits the member even when the run produced
	// no log, while listings omit it entirely.
	Output *string `json:"output,omitempty"`
	// The submodules and Git LFS pointers of a file sync's own clone (#1628, D7).
	capturemanifest.Members
}

// InventorySyncRelationships: the inventory always, the source when the run had one.
type InventorySyncRelationships struct {
	Inventory jsonapi.Relationship  `json:"inventory"`
	Source    *jsonapi.Relationship `json:"source,omitempty"`
}

// TemplateVariableAttributes is the TFE vars attribute block; a sensitive value is masked.
type TemplateVariableAttributes struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Description string `json:"description"`
	Sensitive   bool   `json:"sensitive"`
	Category    string `json:"category"`
	HCL         bool   `json:"hcl"`
}

// ConfigurableRelationship is TFE's naming for the variable's owner.
type ConfigurableRelationship struct {
	Configurable jsonapi.Relationship `json:"configurable"`
}

// PlaybookFileAttributes describe one candidate playbook file of a repository scan, an
// ansible-playbook-files resource keyed by its path (#858, D5).
type PlaybookFileAttributes struct {
	Name       string `json:"name"`
	Registered bool   `json:"registered"`
}

// PlaybookFileRelationships relate a registered file to its playbook, which is how the UI
// greys it out.
type PlaybookFileRelationships struct {
	Playbook jsonapi.Relationship `json:"playbook"`
}

// BulkImportMeta is the outcome of a bulk import beside the playbooks it answers with: the
// tallies, and each file that failed with why.
type BulkImportMeta struct {
	Created    int                 `json:"created"`
	Skipped    int                 `json:"skipped"`
	Failed     int                 `json:"failed"`
	FailedRows []BulkImportFailure `json:"failed-rows"`
}

// BulkImportFailure is one file the import could not register.
type BulkImportFailure struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// FindOrCreateMeta reports whether the find-or-create action created the playbook or found
// an existing one.
type FindOrCreateMeta struct {
	Created bool `json:"created"`
}

// CredentialAttributes is the ansible-credentials attribute block. Sensitive values are
// never included; the has-* booleans report only whether one is stored.
type CredentialAttributes struct {
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	CredentialType models.CredentialType `json:"credential-type"`
	Username       string                `json:"username"`
	// VaultID is the label of a vault credential, and empty on an unlabelled one and on every other type.
	VaultID               string `json:"vault-id"`
	AzureTenantID         string `json:"azure-tenant-id"`
	AzureClientID         string `json:"azure-client-id"`
	AzureSubscriptionID   string `json:"azure-subscription-id"`
	AzureCloudEnvironment string `json:"azure-cloud-environment" doc:"The Azure cloud of an Azure credential, and empty for the public one and on every other type."`
	// SSHPort is null, and SSHBecomeUser and BecomeMethod are empty, on a credential without one.
	SSHPort            *int   `json:"ssh-port"`
	SSHCertificate     string `json:"ssh-certificate" doc:"The signed OpenSSH certificate of a machine credential's private key, and empty without one."`
	SSHBecomeUser      string `json:"ssh-become-user"`
	BecomeMethod       string `json:"become-method"`
	HasSSHPrivateKey   bool   `json:"has-ssh-private-key"`
	HasSSHPassphrase   bool   `json:"has-ssh-passphrase"`
	HasPassword        bool   `json:"has-password"`
	HasVaultPassword   bool   `json:"has-vault-password"`
	HasBecomePassword  bool   `json:"has-become-password"`
	HasAWSSessionToken bool   `json:"has-aws-session-token" doc:"Whether an AWS credential holds the session token of a temporary key."`
	// AppliesConnectionSettings is true for a machine credential with a become user, a become method or
	// a port, which its jobs offer their play.
	AppliesConnectionSettings bool `json:"applies-connection-settings"`
	// CredentialTypeName is empty, Inputs is null and SecretInputsSet is empty on a built-in kind.
	CredentialTypeName string          `json:"credential-type-name" doc:"The name of a custom credential's type, and empty for a built-in kind."`
	Inputs             json.RawMessage `json:"inputs" doc:"The values of a custom credential's fields that are not secret, by the field's ID. Null for a built-in kind."`
	SecretInputsSet    []string        `json:"secret-inputs-set" doc:"The IDs of a custom credential's secret fields that hold a value. The values are never returned."`
	CreatedAt          string          `json:"created-at"`
	UpdatedAt          string          `json:"updated-at"`
}

// CredentialListMeta is the credentials list's meta: its pagination, and what this API's credentials
// can do, which an empty list states too.
type CredentialListMeta struct {
	jsonapi.PaginationMeta
	Capabilities []string `json:"capabilities"`
}

// CredentialRelationships are a credential's organization, and its project: null for one that the
// whole organization uses. The project is always present, as an inventory's is.
type CredentialRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
	Project      jsonapi.Relationship `json:"project"`
	// CredentialType is null for a built-in kind.
	CredentialType jsonapi.Relationship `json:"credential-type"`
}

// AdHocModulesAttributes lists the ad-hoc modules an organization may run.
type AdHocModulesAttributes struct {
	Modules []string `json:"modules"`
	// SupportsCheckMode and SupportsDiffMode say that Run Command reads check-mode and diff-mode. An
	// API without them would ignore the attributes and run the command for real, so a client offers a
	// mode only when its member is true.
	SupportsCheckMode bool `json:"supports-check-mode" doc:"Run Command of this API reads check-mode. It does not say that a module supports check mode."`
	SupportsDiffMode  bool `json:"supports-diff-mode" doc:"Run Command of this API reads diff-mode. It does not say that a module reports differences."`
}

// CallbackJobAttributes is the provisioning-callback acknowledgment: just enough for the
// caller to poll the job it started.
type CallbackJobAttributes struct {
	Status models.AnsibleJobStatus `json:"status"`
	Limit  string                  `json:"limit"`
}

// TemplateCredentialAttributes is the slim credential projection on a job template - name
// and type only, never a secret.
type TemplateCredentialAttributes struct {
	Name           string                `json:"name"`
	CredentialType models.CredentialType `json:"credential-type"`
	// CredentialTypeName is empty on a built-in kind.
	CredentialTypeName string `json:"credential-type-name" doc:"The name of a custom credential's type, and empty for a built-in kind."`
	VaultID            string `json:"vault-id"`
	Username           string `json:"username"`
}

// TeamAccessAttributes is the read-only per-team access summary for a job template.
type TeamAccessAttributes struct {
	TeamName string `json:"team-name"`
	Read     bool   `json:"read"`
	Write    bool   `json:"write"`
	Execute  bool   `json:"execute"`
}
