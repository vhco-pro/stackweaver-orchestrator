// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/vcsbinding"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// Typed organization-membership wire shapes (#760).

// OrgMembershipAttributes: Role is always null (roles are deprecated; permissions come from
// team memberships), typed *string to keep the member present.
type OrgMembershipAttributes struct {
	Email     string  `json:"email"`
	Status    string  `json:"status"`
	Role      *string `json:"role"`
	CreatedAt string  `json:"created-at"`
	Username  string  `json:"username"`
	Name      string  `json:"name"`
}

// OrgMembershipRelationships starts with an empty teams relationship until the caller's visible
// teams for that membership are known.
type OrgMembershipRelationships struct {
	Organization jsonapi.Relationship     `json:"organization"`
	User         jsonapi.Relationship     `json:"user"`
	Teams        jsonapi.ManyRelationship `json:"teams"`
}

// OrgMembershipResource has mutable relationships for the teams decoration.
type OrgMembershipResource struct {
	ID            string                      `json:"id"`
	Type          string                      `json:"type"`
	Attributes    OrgMembershipAttributes     `json:"attributes"`
	Relationships *OrgMembershipRelationships `json:"relationships"`
}

// OrganizationInvitationAttributes is the pending membership's personal account view.
type OrganizationInvitationAttributes struct {
	CreatedAt        string `json:"created-at"`
	OrganizationName string `json:"organization-name"`
}

// IncludedUserAttributes is the sideloaded user payload; email and name may be empty (admin
// users created before auth) and the frontend renders the fallback.
type IncludedUserAttributes struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Name     string `json:"name"`
}

// IncludedTeamAttributes is the sideloaded team payload.
type IncludedTeamAttributes struct {
	Name          string  `json:"name"`
	Description   string  `json:"description"`
	Visibility    string  `json:"visibility"`
	SSOProviderID *string `json:"sso-provider-id"`
}

// Typed team wire shapes (#760).

// TeamOrganizationAccessAttributes mirrors the TFE organization-access block plus the
// StackWeaver Ansible members; the nil-access default is simply the zero value.
type TeamOrganizationAccessAttributes struct {
	ManagePolicies            bool `json:"manage-policies"`
	ManagePolicyOverrides     bool `json:"manage-policy-overrides"`
	ManageWorkspaces          bool `json:"manage-workspaces"`
	ManageVCSSettings         bool `json:"manage-vcs-settings"`
	ManageProviders           bool `json:"manage-providers"`
	ManageModules             bool `json:"manage-modules"`
	ManageRunTasks            bool `json:"manage-run-tasks"`
	ManageProjects            bool `json:"manage-projects"`
	ReadWorkspaces            bool `json:"read-workspaces"`
	ReadProjects              bool `json:"read-projects"`
	ManageMembership          bool `json:"manage-membership"`
	ManageTeams               bool `json:"manage-teams"`
	ManageOrganizationAccess  bool `json:"manage-organization-access"`
	AccessSecretTeams         bool `json:"access-secret-teams"`
	ManageAgentPools          bool `json:"manage-agent-pools"`
	ManageAnsible             bool `json:"manage-ansible"`
	ReadAnsible               bool `json:"read-ansible"`
	ManageAnsiblePlaybooks    bool `json:"manage-ansible-playbooks"`
	ReadAnsiblePlaybooks      bool `json:"read-ansible-playbooks"`
	ManageAnsibleInventories  bool `json:"manage-ansible-inventories"`
	ReadAnsibleInventories    bool `json:"read-ansible-inventories"`
	ManageAnsibleCredentials  bool `json:"manage-ansible-credentials"`
	ReadAnsibleCredentials    bool `json:"read-ansible-credentials"`
	ManageAnsibleJobTemplates bool `json:"manage-ansible-job-templates"`
	ReadAnsibleJobTemplates   bool `json:"read-ansible-job-templates"`
	ManageAnsibleJobs         bool `json:"manage-ansible-jobs"`
	ReadAnsibleJobs           bool `json:"read-ansible-jobs"`
	ManageAnsibleSchedules    bool `json:"manage-ansible-schedules"`
	ReadAnsibleSchedules      bool `json:"read-ansible-schedules"`
}

// TeamPermissions reflects the CALLER's team-management rights, set by the handler after the
// base builder runs - the typed equivalent of the map overwrite it used to do.
type TeamPermissions struct {
	CanUpdateMembership         bool `json:"can-update-membership"`
	CanDestroy                  bool `json:"can-destroy"`
	CanUpdateOrganizationAccess bool `json:"can-update-organization-access"`
	CanUpdateAPIToken           bool `json:"can-update-api-token"`
	CanUpdateVisibility         bool `json:"can-update-visibility"`
}

// TeamAttributes is the teams attribute block. SSOTeamID is a pointer: present as null.
type TeamAttributes struct {
	Name                       string                           `json:"name"`
	Description                string                           `json:"description"`
	Visibility                 string                           `json:"visibility"`
	UsersCount                 int                              `json:"users-count"`
	AllowMemberTokenManagement bool                             `json:"allow-member-token-management"`
	OrganizationAccess         TeamOrganizationAccessAttributes `json:"organization-access"`
	SSOTeamID                  *string                          `json:"sso-team-id"`
	// SSOProviderID is the Zitadel identity provider whose sign-ins manage the team, null for none.
	// The key is always present, which is how a client knows the API has the attribute.
	SSOProviderID *string         `json:"sso-provider-id"`
	Permissions   TeamPermissions `json:"permissions"`
}

// TeamAuthTokenRelationship is TFE's authentication-token relation: an empty meta object.
type TeamAuthTokenRelationship struct {
	Meta struct{} `json:"meta"`
}

// TeamRelationships: organization-memberships starts empty and is filled by the show handler.
type TeamRelationships struct {
	Users                   jsonapi.ManyRelationship  `json:"users"`
	OrganizationMemberships jsonapi.ManyRelationship  `json:"organization-memberships"`
	AuthenticationToken     TeamAuthTokenRelationship `json:"authentication-token"`
}

// TeamResource has mutable attributes/relationships for the handler decorations.
type TeamResource struct {
	ID            string             `json:"id"`
	Type          string             `json:"type"`
	Attributes    TeamAttributes     `json:"attributes"`
	Relationships *TeamRelationships `json:"relationships"`
	Links         jsonapi.SelfLink   `json:"links"`
}

// AgentPoolAttributes is the TFE agent-pools attribute block.
type AgentPoolAttributes struct {
	Name               string `json:"name"`
	AgentCount         int    `json:"agent-count"`
	OrganizationScoped bool   `json:"organization-scoped"`
	CreatedAt          string `json:"created-at"`
	// The native pool settings (#933, D4, D7, D15), beside the TFE attributes: how long a failed
	// job's container or pod is kept, each job's limits and whether they are required, and the
	// launcher's local read-through cache.
	Kind              string `json:"kind"`
	KeepFailedJobsFor int    `json:"keep-failed-jobs-for"`
	CPULimit          string `json:"cpu-limit"`
	MemoryLimit       string `json:"memory-limit"`
	LimitsRequired    bool   `json:"limits-required"`
	LocalReadthrough  bool   `json:"local-readthrough"`
	// MaxConcurrentJobs and PlacementGroup are a hosted pool's cap and group (D9), written by a
	// platform administrator only; absent on a customer pool.
	MaxConcurrentJobs *int    `json:"max-concurrent-jobs,omitempty"`
	PlacementGroup    *string `json:"placement-group,omitempty"`
}

// AgentPoolRelationships: the scoping relations appear only when populated.
type AgentPoolRelationships struct {
	Organization       jsonapi.Relationship      `json:"organization"`
	AllowedWorkspaces  *jsonapi.ManyRelationship `json:"allowed-workspaces,omitempty"`
	AllowedProjects    *jsonapi.ManyRelationship `json:"allowed-projects,omitempty"`
	ExcludedWorkspaces *jsonapi.ManyRelationship `json:"excluded-workspaces,omitempty"`
}

// AgentAttributes is the TFE agents shape: id, name, ip-address, status, last-ping-at.
type AgentAttributes struct {
	Name       string  `json:"name"`
	IPAddress  string  `json:"ip-address"`
	Status     string  `json:"status"`
	LastPingAt *string `json:"last-ping-at"`
	// Driver and NetworkMode are what the agent's launcher reported at registration (#933, D4,
	// D5, AC22): read-only, since a launcher's network mode is its installer's setting and no
	// route changes it.
	Driver      string `json:"driver"`
	NetworkMode string `json:"network-mode"`
	LauncherSettingsAttributes
}

// LauncherSettingsAttributes are a launcher's hosted.strict, cache verification mode and node cache
// as it reported them at registration (#933, D0, D15), read-only.
type LauncherSettingsAttributes struct {
	HostedStrict        bool   `json:"hosted-strict"`
	CacheVerification   string `json:"cache-verification"`
	LocalCache          bool   `json:"local-cache"`
	LocalCacheSizeLimit int64  `json:"local-cache-size-limit"`
}

// launcherSettings reads a runner's LauncherSettingsAttributes.
func launcherSettings(r *models.Runner) LauncherSettingsAttributes {
	return LauncherSettingsAttributes{
		HostedStrict: r.HostedStrict, CacheVerification: r.CacheVerification,
		LocalCache: r.LocalCache, LocalCacheSizeLimit: r.LocalCacheSizeLimit,
	}
}

// QueueDepthAttributes is the StackWeaver queue-depths extension.
type QueueDepthAttributes struct {
	PendingTerraformJobs int64 `json:"pending-terraform-jobs"`
	PendingAnsibleJobs   int64 `json:"pending-ansible-jobs"`
	PendingWorkItems     int64 `json:"pending-work-items"`
	TotalPending         int64 `json:"total-pending"`
	BusyRunners          int64 `json:"busy-runners"`
	TotalRunners         int64 `json:"total-runners"`
	IdleRunners          int64 `json:"idle-runners"`
	// PendingByEngine, Capacity, InFlight and Headroom size the pool's launchers by engine (#933,
	// D11): what is waiting per engine, the jobs the online launchers take at once, what they hold
	// now and what they have left.
	PendingByEngine QueueDepthEngines `json:"pending-by-engine"`
	Capacity        int64             `json:"capacity"`
	InFlight        int64             `json:"in-flight"`
	Headroom        int64             `json:"headroom"`
}

// QueueDepthEngines is a pool's pending work by the engine it needs; any is work every launcher
// takes (the snapshot syncs).
type QueueDepthEngines struct {
	Tofu    int64 `json:"tofu"`
	Ansible int64 `json:"ansible"`
	Any     int64 `json:"any"`
}

// VCSConnectionAttributes: snake_case members, a StackWeaver-native surface predating the
// hyphenated convention; renaming them is a wire change and not this task.
type VCSConnectionAttributes struct {
	OrganizationScoped bool               `json:"organization-scoped"`
	Provider           models.VCSProvider `json:"provider"`
	AccountName        string             `json:"account_name"`
	AccountType        string             `json:"account_type"`
	// InstallationID is the GitHub App installation of an App connection, empty for any other
	// connection (#938). It is an identifier GitHub shows in the installation's settings URL, not
	// a secret, and the UI builds the "Configure on GitHub" link from it.
	InstallationID string  `json:"installation_id"`
	TokenExpiresAt *string `json:"token_expires_at"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
	// HealthStatus sums up how the connection's provider calls go; GET /vcs-connections/:id/health
	// has the detail. It is new, so it takes the hyphenated spelling.
	HealthStatus    models.VCSHealthStatus     `json:"health-status"`
	Capabilities    []string                   `json:"capabilities"`
	ResourceCount   *int64                     `json:"resource-count,omitempty"`
	AccountID       *string                    `json:"account_id,omitempty"`
	LastReattach    *models.VCSReattachOutcome `json:"last-reattach,omitempty"`
	ReattachPending bool                       `json:"reattach-pending,omitempty"`
	*GitConnectionReadAttributes
}

// VCSConnectionRelationships identifies the organization and allowed projects.
type VCSConnectionRelationships struct {
	Organization    jsonapi.Relationship           `json:"organization"`
	AllowedProjects VCSAllowedProjectsRelationship `json:"allowed-projects"`
}

type VCSAllowedProjectsRelationship struct {
	Data []jsonapi.ResourceID   `json:"data"`
	Meta VCSAllowedProjectsMeta `json:"meta"`
}

type VCSAllowedProjectsMeta struct {
	Total int `json:"total"`
}

// vcsConnectionResource builds the shared shape. The connection must have been read with its health.
func vcsConnectionResource(conn *models.VCSConnection, projectsVisible vcsConnectionAudience) jsonapi.Resource[VCSConnectionAttributes] {
	projects := make([]jsonapi.ResourceID, 0, len(conn.AllowedProjects))
	for _, p := range conn.AllowedProjects {
		if projectsVisible.manages || projectsVisible.projects.HasProject(p.ID) {
			projects = append(projects, jsonapi.ResourceID{Type: "projects", ID: p.ID.String()})
		}
	}
	return jsonapi.Resource[VCSConnectionAttributes]{
		ID:   conn.ID.String(),
		Type: "vcs-connections",
		Attributes: VCSConnectionAttributes{
			Provider:           conn.Provider,
			OrganizationScoped: conn.IsOrganizationScoped(),
			AccountName:        conn.AccountName,
			AccountType:        conn.AccountType,
			InstallationID:     conn.InstallationID,
			TokenExpiresAt:     jsonapi.FormatTimePtr(conn.TokenExpiresAt),
			CreatedAt:          jsonapi.FormatTime(conn.CreatedAt),
			UpdatedAt:          jsonapi.FormatTime(conn.UpdatedAt),
			HealthStatus:       conn.Health.Status(time.Now()),
			Capabilities:       vcs.Capabilities(conn),
			AccountID:          conn.AccountID,
			LastReattach:       conn.LastReattach,
			ReattachPending:    conn.ReattachPendingAt != nil,
		},
		Relationships: VCSConnectionRelationships{
			Organization:    jsonapi.ToOne(conn.OrganizationID.String(), "organizations"),
			AllowedProjects: VCSAllowedProjectsRelationship{Data: projects, Meta: VCSAllowedProjectsMeta{Total: len(conn.AllowedProjects)}},
		},
	}
}

// WorkspaceOnlyRelationshipsNamed is the single organization relationship block.
type WorkspaceOnlyRelationshipsNamed struct {
	Organization jsonapi.Relationship `json:"organization"`
}

// VCSRepositoryAttributes describe a vcs-repositories resource, one repository a provider lists
// for a connection, keyed by the provider's own repository id (#858, D6).
type VCSRepositoryAttributes struct {
	RepositoryID  string `json:"repository-id,omitempty"`
	Name          string `json:"name"`
	FullName      string `json:"full-name"`
	Description   string `json:"description"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default-branch"`
	URL           string `json:"url"`
	CloneURL      string `json:"clone-url"`
	SSHURL        string `json:"ssh-url"`
}

// VCSProjectAttributes describe a vcs-projects resource (Azure DevOps projects).
type VCSProjectAttributes struct {
	Name string `json:"name"`
}

// VCSBranchAttributes describe a vcs-branches resource, keyed by the branch name.
type VCSBranchAttributes struct {
	Protected bool   `json:"protected"`
	CommitSHA string `json:"commit-sha"`
	CommitURL string `json:"commit-url"`
}

// VCSFileAttributes describe a vcs-files resource, keyed by the file's path in the repository.
// A listing carries no attributes; reading one file carries its content and the ref it was read
// at.
type VCSFileAttributes struct {
	Content *string `json:"content,omitempty"`
	Ref     *string `json:"ref,omitempty"`
}

// ProjectSettingOverwrites mirrors TFE's setting-overwrites block; the provider sets both
// flags together, so they reflect one stored flag.
type ProjectSettingOverwrites struct {
	DefaultExecutionMode bool `json:"default-execution-mode"`
	DefaultAgentPool     bool `json:"default-agent-pool"`
}

// ProjectPermissions reports the caller's authority to manage team access on the project.
type ProjectPermissions struct {
	CanManageTeamAccess bool `json:"can-manage-team-access"`
}

// ProjectAttributes is the TFE projects attribute block. The count members are pointers with
// omitempty: the detail (with-counts) variant always sets them, the list variant never does.
type ProjectAttributes struct {
	Permissions                 ProjectPermissions       `json:"permissions"`
	Name                        string                   `json:"name"`
	Description                 string                   `json:"description"`
	AutoDestroyActivityDuration *string                  `json:"auto-destroy-activity-duration"`
	IsUnified                   bool                     `json:"is-unified"`
	DefaultExecutionMode        string                   `json:"default-execution-mode"`
	SettingOverwrites           ProjectSettingOverwrites `json:"setting-overwrites"`
	// Stackweaver extensions: the project's level of the level rule (empty or zero inherits).
	TofuVersion      string `json:"tofu-version"`
	RunTimeout       int    `json:"run-timeout"`
	ProviderLockMode string `json:"provider-lock-mode"`
	// The project's run images, one per engine, and identity binding (#933, D6, D8); null inherits.
	TofuRunImageID    *string `json:"tofu-run-image-id"`
	AnsibleRunImageID *string `json:"ansible-run-image-id"`
	IdentityBindingID *string `json:"identity-binding-id"`
	// The collections the project's Ansible jobs take from the job image (#1600, D1); never null.
	AnsibleImageCollections []string `json:"ansible-image-collections"`
	CreatedAt               string   `json:"created-at"`
	UpdatedAt               string   `json:"updated-at"`
	WorkspacesCount         *int     `json:"workspaces-count,omitempty"`
	InventoriesCount        *int     `json:"inventories-count,omitempty"`
	PlaybooksCount          *int     `json:"playbooks-count,omitempty"`
	JobTemplatesCount       *int     `json:"job-templates-count,omitempty"`
	WorkflowsCount          *int     `json:"workflows-count,omitempty"`
	CredentialsCount        *int     `json:"credentials-count,omitempty"`
}

// ProjectRelationships: default-agent-pool is always present, {data: null} when unset (TFE
// contract). The tag-binding relations are decorated post-hoc on ?include requests and stay
// any until tag_bindings.go is typed.
type ProjectRelationships struct {
	Organization         jsonapi.Relationship `json:"organization"`
	DefaultAgentPool     jsonapi.Relationship `json:"default-agent-pool"`
	EffectiveTagBindings any                  `json:"effective-tag-bindings,omitempty"`
	TagBindings          any                  `json:"tag-bindings,omitempty"`
}

// TeamWorkspacePermissions is the custom-permissions block of a team-workspaces resource;
// every member is emitted, with TFE's defaults filled for unset fields.
type TeamWorkspacePermissions struct {
	Runs             string `json:"runs"`
	Variables        string `json:"variables"`
	StateVersions    string `json:"state-versions"`
	SentinelMocks    string `json:"sentinel-mocks"`
	WorkspaceLocking bool   `json:"workspace-locking"`
	RunTasks         bool   `json:"run-tasks"`
}

// TeamWorkspaceAccessAttributes: "custom" + permissions when any custom field is set, the
// fixed level alone otherwise, and {} when neither is stored.
type TeamWorkspaceAccessAttributes struct {
	Access      string                    `json:"access,omitempty"`
	Permissions *TeamWorkspacePermissions `json:"permissions,omitempty"`
}

// TeamAndWorkspaceRelationships is the fixed relation pair of a team-workspaces resource.
type TeamAndWorkspaceRelationships struct {
	Team      jsonapi.Relationship `json:"team"`
	Workspace jsonapi.Relationship `json:"workspace"`
}

// TeamProjectProjectAccess is the project-access block of a team-projects resource.
type TeamProjectProjectAccess struct {
	Settings     string `json:"settings"`
	Teams        string `json:"teams"`
	VariableSets string `json:"variable-sets"`
}

// TeamProjectWorkspaceAccess is the workspace-access block of a team-projects resource.
type TeamProjectWorkspaceAccess struct {
	Runs          string `json:"runs"`
	SentinelMocks string `json:"sentinel-mocks"`
	StateVersions string `json:"state-versions"`
	Variables     string `json:"variables"`
	Create        bool   `json:"create"`
	Locking       bool   `json:"locking"`
	Move          bool   `json:"move"`
	Delete        bool   `json:"delete"`
	RunTasks      bool   `json:"run-tasks"`
}

// TeamProjectAccessAttributes mirrors TeamWorkspaceAccessAttributes for team-projects.
type TeamProjectAccessAttributes struct {
	Access          string                      `json:"access,omitempty"`
	ProjectAccess   *TeamProjectProjectAccess   `json:"project-access,omitempty"`
	WorkspaceAccess *TeamProjectWorkspaceAccess `json:"workspace-access,omitempty"`
}

// TeamAndProjectRelationships is the fixed relation pair of a team-projects resource.
type TeamAndProjectRelationships struct {
	Team    jsonapi.Relationship `json:"team"`
	Project jsonapi.Relationship `json:"project"`
}

// RunnerRecentJob is one row of the runner detail's job history (snake_case members - a
// StackWeaver-native surface).
type RunnerRecentJob struct {
	ID            string                    `json:"id"`
	JobType       models.JobType            `json:"job_type"`
	JobID         string                    `json:"job_id"`
	WorkspaceID   string                    `json:"workspace_id"`
	WorkspaceName string                    `json:"workspace_name"`
	Status        models.JobExecutionStatus `json:"status"`
	StartedAt     *string                   `json:"started_at"`
	FinishedAt    *string                   `json:"finished_at"`
	DurationMS    int64                     `json:"duration_ms"`
}

// RunnerAttributes is the runners attribute block. RecentJobs is a slice pointer because the
// detail endpoint always emits the member (even empty) while the listing never does.
type RunnerAttributes struct {
	Name                 string                   `json:"name"`
	Description          string                   `json:"description"`
	AgentPoolID          string                   `json:"agent-pool-id"`
	RunnerType           models.RunnerType        `json:"runner-type"`
	Status               models.RunnerStatus      `json:"status"`
	Hostname             string                   `json:"hostname"`
	IPAddress            string                   `json:"ip-address"`
	OSType               string                   `json:"os-type"`
	OSVersion            string                   `json:"os-version"`
	AgentVersion         string                   `json:"agent-version"`
	Labels               models.RunnerLabels      `json:"labels"`
	TofuVersion          string                   `json:"tofu-version"`
	AnsibleVersion       string                   `json:"ansible-version"`
	AvailableCollections models.RunnerCollections `json:"available-collections"`
	MaxConcurrentJobs    int                      `json:"max-concurrent-jobs"`
	CurrentJobs          int                      `json:"current-jobs"`
	LastHeartbeatAt      *string                  `json:"last-heartbeat-at"`
	RegisteredAt         string                   `json:"registered-at"`
	AgentPoolName        string                   `json:"agent-pool-name,omitempty"`
	// Driver and NetworkMode are what the runner's launcher reported at registration, read-only
	// (#933, D4, D5, AC22).
	Driver      string `json:"driver"`
	NetworkMode string `json:"network-mode"`
	LauncherSettingsAttributes
	// DrainRequestedAt is when the runner was asked to drain; null while it is not (D11).
	DrainRequestedAt *string            `json:"drain-requested-at"`
	RecentJobs       *[]RunnerRecentJob `json:"recent_jobs,omitempty"`
}

// OrgAndAgentPoolRelationships is the fixed relation pair of a runners resource.
type OrgAndAgentPoolRelationships struct {
	Organization jsonapi.Relationship `json:"organization"`
	AgentPool    jsonapi.Relationship `json:"agent-pool"`
}

// RunnerStatsAttributes is the runner-stats counter block.
type RunnerStatsAttributes struct {
	Total   int64 `json:"total"`
	Online  int64 `json:"online"`
	Offline int64 `json:"offline"`
}

// RunnerStatsDocument has no id member on the wire (the old map never set one), so it cannot
// use jsonapi.Resource.
type RunnerStatsDocument struct {
	Type       string                `json:"type"`
	Attributes RunnerStatsAttributes `json:"attributes"`
}

// VCSInstallURLMeta and VCSAuthURLMeta are the meta of the URL-issuing installation steps: a URL
// computed for this request has no identity of its own, so it is meta alone (#858, D6).
type VCSInstallURLMeta struct {
	InstallURL string `json:"install-url"`
}

type VCSAuthURLMeta struct {
	AuthURL string `json:"auth-url"`
}

// VCSConnectionAckAttributes is the slim acknowledgment the OAuth callback paths return;
// the GitHub App path adds account_type, the Azure DevOps path never does.
type VCSConnectionAckAttributes struct {
	Provider    models.VCSProvider `json:"provider"`
	AccountName string             `json:"account_name"`
}

type VCSConnectionAckWithTypeAttributes struct {
	Provider        models.VCSProvider         `json:"provider"`
	AccountName     string                     `json:"account_name"`
	AccountType     string                     `json:"account_type"`
	LastReattach    *models.VCSReattachOutcome `json:"last-reattach,omitempty"`
	ReattachPending bool                       `json:"reattach-pending,omitempty"`
}

// PublishedModuleAttributes is the StackWeaver registry-modules management surface
// (snake_case members). The VCS members appear only when a connection is wired; the listing
// adds version/published/download tracking the create ack never carries.
type PublishedModuleAttributes struct {
	vcsbinding.Attributes
	VCSConnectionID string  `json:"vcs_connection_id,omitempty"`
	Name            string  `json:"name"`
	Provider        string  `json:"provider"`
	Description     string  `json:"description"`
	VCSRepository   string  `json:"vcs_repository"`
	AutoPublishTags bool    `json:"auto_publish_tags"`
	VCSProvider     string  `json:"vcs_provider,omitempty"`
	VCSAccountName  string  `json:"vcs_account_name,omitempty"`
	LatestVersion   *string `json:"latest_version,omitempty"`
	PublishedAt     *string `json:"published_at,omitempty"`
	Downloads       *int    `json:"downloads,omitempty"`
}

// PublishedModuleVersionAttributes is one module version in the management listing. The
// parsed-config members forward stored JSONB blobs verbatim (null until parsed).
type PublishedModuleVersionAttributes struct {
	Version      string `json:"version"`
	Source       string `json:"source"`
	Readme       string `json:"readme"`
	PublishedAt  string `json:"published_at"`
	Downloads    int    `json:"downloads"`
	Inputs       any    `json:"inputs"`
	Outputs      any    `json:"outputs"`
	Dependencies any    `json:"dependencies"`
	Resources    any    `json:"resources"`
	Submodules   any    `json:"submodules"`
	TarballSize  int64  `json:"tarball_size"`
}

// PublishedModuleVersionAckAttributes is the slim upload acknowledgment.
type PublishedModuleVersionAckAttributes struct {
	Version     string `json:"version"`
	PublishedAt string `json:"published_at"`
}

// RegistryProviderPermissions is the go-tfe registry-providers permissions block.
type RegistryProviderPermissions struct {
	CanDelete bool `json:"can-delete"`
}

// RegistryProviderAttributes is the go-tfe registry-providers attribute block.
type RegistryProviderAttributes struct {
	Name         string                      `json:"name"`
	Namespace    string                      `json:"namespace"`
	RegistryName string                      `json:"registry-name"`
	CreatedAt    string                      `json:"created-at"`
	UpdatedAt    string                      `json:"updated-at"`
	Permissions  RegistryProviderPermissions `json:"permissions"`
}

// ProviderPlatformAckAttributes acknowledges a platform binary upload.
type ProviderPlatformAckAttributes struct {
	OS                     string `json:"os"`
	Arch                   string `json:"arch"`
	Filename               string `json:"filename"`
	Shasum                 string `json:"shasum"`
	ProviderBinaryUploaded bool   `json:"provider-binary-uploaded"`
}

// GPGKeyAttributes is the TFE gpg-keys attribute block. SourceURL is a pointer emitted as
// null: the provider distinguishes null from empty string.
type GPGKeyAttributes struct {
	ASCIIArmor     string  `json:"ascii-armor"`
	CreatedAt      string  `json:"created-at"`
	UpdatedAt      string  `json:"updated-at"`
	KeyID          string  `json:"key-id"`
	Namespace      string  `json:"namespace"`
	Source         string  `json:"source"`
	SourceURL      *string `json:"source-url"`
	TrustSignature string  `json:"trust-signature"`
}

// The four workload-identity configuration surfaces share a shape - one attribute block per
// cloud, an organization relationship and a self link - but each cloud's attributes are its
// own, so they get one type each rather than a lowest-common-denominator map.

// AWSOIDCConfigAttributes is the aws-oidc-configurations attribute block.
type AWSOIDCConfigAttributes struct {
	RoleARN string `json:"role-arn"`
}

// GCPOIDCConfigAttributes is the gcp-oidc-configurations attribute block.
type GCPOIDCConfigAttributes struct {
	ServiceAccountEmail  string `json:"service-account-email"`
	ProjectNumber        string `json:"project-number"`
	WorkloadProviderName string `json:"workload-provider-name"`
}

// AzureOIDCConfigAttributes is the azure-oidc-configurations attribute block.
type AzureOIDCConfigAttributes struct {
	ClientID       string `json:"client-id"`
	SubscriptionID string `json:"subscription-id"`
	TenantID       string `json:"tenant-id"`
}

// VaultOIDCConfigAttributes is the vault-oidc-configurations attribute block. The member
// names deliberately differ from the model field names (role, auth-path, encoded-cacert).
type VaultOIDCConfigAttributes struct {
	Address       string `json:"address"`
	Role          string `json:"role"`
	Namespace     string `json:"namespace"`
	AuthPath      string `json:"auth-path"`
	EncodedCACert string `json:"encoded-cacert"`
}

// TagBindingAttributes is one key/value tag on a project or workspace.
type TagBindingAttributes struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// DashboardOrgCounts is one organization's row in the dashboard roll-up. The trailing
// members are pointers because the map added them only when the caller is entitled to see
// them: a hard zero would read as "no runners offline" to a member who simply is not
// allowed to know.
type DashboardOrgCounts struct {
	ID                              string `json:"id"`
	Name                            string `json:"name"`
	Description                     string `json:"description"`
	Projects                        int64  `json:"projects"`
	TerraformWorkspaces             int64  `json:"terraform_workspaces"`
	AnsiblePlaybooks                int64  `json:"ansible_playbooks"`
	ActiveTerraformRuns             int64  `json:"active_terraform_runs"`
	PendingTerraformRuns            int64  `json:"pending_terraform_runs"`
	AwaitingApproval                int64  `json:"awaiting_approval"`
	PendingWorkflowApprovals        int64  `json:"pending_workflow_approvals"`
	ErroredWorkspaces               int64  `json:"errored_workspaces"`
	ErroredJobTemplates             int64  `json:"errored_job_templates"`
	FailedInventorySyncs            int64  `json:"failed_inventory_syncs"`
	RecentRunFailures               int64  `json:"recent_run_failures"`
	RecentJobFailures               int64  `json:"recent_job_failures"`
	ActiveAnsibleJobs               int64  `json:"active_ansible_jobs"`
	CompletedTerraformRunsThisMonth int64  `json:"completed_terraform_runs_this_month"`
	CompletedAnsibleJobsThisMonth   int64  `json:"completed_ansible_jobs_this_month"`
	OpenChangeRequests              *int64 `json:"open_change_requests,omitempty"`
	RunnersTotal                    *int64 `json:"runners_total,omitempty"`
	RunnersOffline                  *int64 `json:"runners_offline,omitempty"`
}

// DashboardStatsAttributes is the cross-org roll-up plus the per-org breakdown.
type DashboardStatsAttributes struct {
	Projects                        int64                `json:"projects"`
	TerraformWorkspaces             int64                `json:"terraform_workspaces"`
	AnsiblePlaybooks                int64                `json:"ansible_playbooks"`
	ActiveTerraformRuns             int64                `json:"active_terraform_runs"`
	PendingTerraformRuns            int64                `json:"pending_terraform_runs"`
	AwaitingApproval                int64                `json:"awaiting_approval"`
	PendingWorkflowApprovals        int64                `json:"pending_workflow_approvals"`
	ErroredWorkspaces               int64                `json:"errored_workspaces"`
	ErroredJobTemplates             int64                `json:"errored_job_templates"`
	FailedInventorySyncs            int64                `json:"failed_inventory_syncs"`
	RecentRunFailures               int64                `json:"recent_run_failures"`
	RecentJobFailures               int64                `json:"recent_job_failures"`
	ActiveAnsibleJobs               int64                `json:"active_ansible_jobs"`
	CompletedTerraformRunsThisMonth int64                `json:"completed_terraform_runs_this_month"`
	CompletedAnsibleJobsThisMonth   int64                `json:"completed_ansible_jobs_this_month"`
	RecentFailureWindowDays         int                  `json:"recent_failure_window_days"`
	Organizations                   []DashboardOrgCounts `json:"organizations"`
}

// DashboardStatsDocument and DashboardOperationsDocument have no id member on the wire, so
// they cannot use jsonapi.Resource.
type DashboardStatsDocument struct {
	Type       string                   `json:"type"`
	Attributes DashboardStatsAttributes `json:"attributes"`
}

// DashboardExecution is one live run or job on the operations strip.
type DashboardExecution struct {
	ID               string `json:"id"`
	Platform         string `json:"platform"`
	OrganizationID   string `json:"organization_id"`
	OrganizationName string `json:"organization_name"`
	Name             string `json:"name"`
	Detail           string `json:"detail"`
	Status           string `json:"status"`
	StartedAt        string `json:"started_at"`
	// Queued is a confirmed apply that no launcher claimed yet. Its status is applying all the same.
	Queued bool `json:"queued"`
}

// DashboardOperationsAttributes carries the live list and whether it was cut short.
type DashboardOperationsAttributes struct {
	Executions []DashboardExecution `json:"executions"`
	// Truncated is true when more work is in flight than the list returns, so the UI can
	// say so rather than implying the list is everything.
	Truncated bool `json:"truncated"`
}

type DashboardOperationsDocument struct {
	Type       string                        `json:"type"`
	Attributes DashboardOperationsAttributes `json:"attributes"`
}

// ActivityAttributes is one audit-log row. The five id members are omitted rather than
// nulled when the event had no such parent, which is what the map did.
type ActivityAttributes struct {
	Action         string              `json:"action"`
	ResourceType   string              `json:"resource_type"`
	Details        models.AuditDetails `json:"details"`
	CreatedAt      string              `json:"created_at"`
	ResourceID     string              `json:"resource_id,omitempty"`
	UserID         string              `json:"user_id,omitempty"`
	OrganizationID string              `json:"organization_id,omitempty"`
	ProjectID      string              `json:"project_id,omitempty"`
	WorkspaceID    string              `json:"workspace_id,omitempty"`
	// PreChain is true for an event from before the audit hash chain (the legacy table), false for
	// one in it.
	PreChain bool `json:"pre-chain"`
}

// AnsibleConfigAttributes is the ansible-configs attribute block.
type AnsibleConfigAttributes struct {
	Scope         string `json:"scope"`
	ConfigContent string `json:"config-content"`
	Masked        bool   `json:"masked,omitempty"`
	CreatedAt     string `json:"created-at"`
	UpdatedAt     string `json:"updated-at"`
}

// AnsibleConfigRelationships expresses the config's scope parent. Exactly one is set, and
// the whole block is omitted when none is (a config always has a scope, but the builder
// never assumed it).
type AnsibleConfigRelationships struct {
	Organization *jsonapi.Relationship `json:"organization,omitempty"`
	Project      *jsonapi.Relationship `json:"project,omitempty"`
	Workspace    *jsonapi.Relationship `json:"workspace,omitempty"`
}

// The token surfaces share the TFE authentication-tokens type but not one attribute block:
// team tokens always report a null description, org tokens carry none at all, and agent
// tokens store theirs as the key name. Each keeps its own type so the difference stays
// visible instead of being flattened into a map.

// TeamTokenAttributes: description is a pointer without omitempty because legacy team tokens
// carry none and the member is emitted as null, which is what a client reads as "unnamed".
type TeamTokenAttributes struct {
	CreatedAt   string  `json:"created-at"`
	LastUsedAt  *string `json:"last-used-at"`
	ExpiredAt   *string `json:"expired-at"`
	Description *string `json:"description"`
	// Token is the plaintext, present only on create.
	Token string `json:"token,omitempty"`
}

// OrgTokenAttributes has no description member at all.
type OrgTokenAttributes struct {
	CreatedAt  string  `json:"created-at"`
	LastUsedAt *string `json:"last-used-at"`
	ExpiredAt  *string `json:"expired-at"`
	Token      string  `json:"token,omitempty"`
}

// AgentTokenAttributes stores its description as the key name. TFE agent tokens have no expiry;
// ExpiredAt is a Stackweaver extension set only on a token retired by rotation, and is omitted
// otherwise so a never-rotated token keeps the exact TFE shape.
type AgentTokenAttributes struct {
	CreatedAt   string  `json:"created-at"`
	LastUsedAt  *string `json:"last-used-at"`
	ExpiredAt   *string `json:"expired-at,omitempty"`
	Description string  `json:"description"`
	Token       string  `json:"token,omitempty"`
}

// The user-bound /api/v2/tokens surface uses snake_case members rather than the kebab-case
// the team/org/agent token routes use. That split is the shipped contract; renaming is a
// wire change and not this task. Create and list are two shapes, not one with optional
// members: create returns the plaintext and no last_used_at, list returns last_used_at
// (null when the token has never been used) and no plaintext. One struct with omitempty
// would silently drop a null last_used_at from every listing.
type UserTokenCreateAttributes struct {
	Token       string  `json:"token"`
	Description string  `json:"description"`
	ExpiresAt   *string `json:"expires_at"`
	CreatedAt   string  `json:"created_at"`
	// PlatformAdminToken is true for a platform admin token (the platform:admin scope, #132).
	PlatformAdminToken bool `json:"platform_admin"`
}

type UserTokenListAttributes struct {
	Description string  `json:"description"`
	LastUsedAt  *string `json:"last_used_at"`
	ExpiresAt   *string `json:"expires_at"`
	CreatedAt   string  `json:"created_at"`
	// PlatformAdminToken is true for a platform admin token (the platform:admin scope, #132).
	PlatformAdminToken bool `json:"platform_admin"`
}

// WebhookEventAttributes is the attribute block of a webhook-events resource: one delivery
// received from a VCS provider, or one change a poll found. Source is "webhook" or "poll".
type WebhookEventAttributes struct {
	Source           string                        `json:"source"`
	EventType        string                        `json:"event-type"`
	Provider         string                        `json:"provider"`
	Repository       string                        `json:"repository"`
	Branch           string                        `json:"branch"`
	Commit           string                        `json:"commit"`
	Status           string                        `json:"status"`
	ResponseCode     int                           `json:"response-code"`
	Message          string                        `json:"message"`
	DeliveredAt      string                        `json:"delivered-at"`
	ProcessedAt      *string                       `json:"processed-at"`
	ComparisonResult string                        `json:"comparison-result,omitempty"`
	ComparisonReason string                        `json:"comparison-reason,omitempty"`
	ComparisonCounts *models.ComparisonEventCounts `json:"comparison-counts,omitempty"`
}

// TofuVersionAttributes is the terraform-versions attribute block. deprecated-reason is a
// pointer with omitempty: the provider always sends "" but maps nil to a null on read, so
// emitting "" would produce a "was null, but now cty.StringVal(\"\")" inconsistency.
type TofuVersionAttributes struct {
	Version          string                 `json:"version"`
	URL              string                 `json:"url"`
	Sha              string                 `json:"sha"`
	Deprecated       bool                   `json:"deprecated"`
	Official         bool                   `json:"official"`
	Enabled          bool                   `json:"enabled"`
	Beta             bool                   `json:"beta"`
	Usage            int                    `json:"usage"`
	CreatedAt        string                 `json:"created-at"`
	Archs            []terraformVersionArch `json:"archs"`
	DeprecatedReason string                 `json:"deprecated-reason,omitempty"`
}

// AccountAttributes is the TFE account (current user) attribute block.
type AccountAttributes struct {
	Username         string `json:"username"`
	Email            string `json:"email"`
	UnconfirmedEmail string `json:"unconfirmed-email,omitempty"`
	IsServiceAccount bool   `json:"is-service-account"`
	AvatarURL        string `json:"avatar-url"`
	V2Only           bool   `json:"v2-only"`
	Name             string `json:"name"`
	Bio              string `json:"bio"`
	Company          string `json:"company"`
	Location         string `json:"location"`
	CreatedAt        string `json:"created-at"`
	UpdatedAt        string `json:"updated-at"`
	// IsSiteAdmin is TFE's site administrator flag: the caller is a platform administrator.
	IsSiteAdmin bool `json:"is-site-admin"`
	// DeclaredByDeployment is a Stackweaver extension: the deployment declared the caller a
	// platform administrator, so the status cannot be revoked through the API.
	DeclaredByDeployment bool               `json:"platform-admin-declared"`
	Permissions          AccountPermissions `json:"permissions"`
}

// AccountPermissions is TFE's permissions object on the account resource.
type AccountPermissions struct {
	CanCreateOrganizations bool `json:"can-create-organizations"`
}

// AgentJobVCS is runnercontract.VCS, the shared runner wire contract.
type AgentJobVCS = runnercontract.VCS

// AgentJobArtifacts is runnercontract.TofuArtifacts, the shared runner wire contract.
type AgentJobArtifacts = runnercontract.TofuArtifacts

// AuthorizeParamsResponse returns the OIDC parameters the login SPA needs. Every member
// past authRequest is passed through only when the original request carried it.
type AuthorizeParamsResponse struct {
	AuthRequest        string `json:"authRequest"`
	LoginHint          string `json:"loginHint,omitempty"`
	Prompt             string `json:"prompt,omitempty"`
	Scope              string `json:"scope,omitempty"`
	Organization       string `json:"organization,omitempty"`
	OrganizationID     string `json:"organizationId,omitempty"`
	OrganizationDomain string `json:"organizationDomain,omitempty"`
}
