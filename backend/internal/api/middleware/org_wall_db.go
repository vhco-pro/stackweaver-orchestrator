// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// dbOrgResolver is the production OrgResolver backed by GORM repositories.
// Each method loads the named resource and chains to its owning org.
type dbOrgResolver struct {
	org              *repository.OrganizationRepository
	project          *repository.ProjectRepository
	workspace        *repository.WorkspaceRepository
	run              *repository.RunRepository
	runTrigger       *repository.RunTriggerRepository
	configVersion    *repository.ConfigurationVersionRepository
	stateVersion     *repository.StateVersionRepository
	stateOutput      *repository.StateVersionOutputRepository
	variable         *repository.VariableRepository
	variableSet      *repository.VariableSetRepository
	gitCredential    *repository.GitCredentialRepository
	team             *repository.TeamRepository
	agentPool        *repository.AgentPoolRepository
	runner           *repository.RunnerRepository
	vcsConnection    *repository.VCSConnectionRepository
	oidcConfig       *repository.AzureOIDCConfigurationRepository
	awsOIDCConfig    *repository.AWSOIDCConfigurationRepository
	gcpOIDCConfig    *repository.GCPOIDCConfigurationRepository
	vaultOIDCConfig  *repository.VaultOIDCConfigurationRepository
	provider         *repository.ProviderRepository
	ansibleInventory *repository.AnsibleInventoryRepository
	ansibleInvSource *repository.AnsibleInventorySourceRepository
	ansibleInvSync   *repository.AnsibleInventorySyncRepository
	ansibleNotifTpl  *repository.AnsibleNotificationRepository
	ansibleCred      *repository.AnsibleCredentialRepository
	ansibleCredType  *repository.AnsibleCredentialTypeRepository
	ansiblePlaybook  *repository.AnsiblePlaybookRepository
	ansibleJobTpl    *repository.AnsibleJobTemplateRepository
	ansibleJobTplVar *repository.AnsibleJobTemplateVariableRepository
	ansibleJob       *repository.AnsibleJobRepository
	ansibleSchedule  *repository.AnsibleScheduleRepository
	ansibleWorkflow  *repository.AnsibleWorkflowRepository
	notificationCfg  *repository.NotificationConfigurationRepository
	changeRequest    *repository.ChangeRequestRepository
	runTask          *repository.RunTaskRepository
	workspaceTask    *repository.WorkspaceTaskRepository
	taskStage        *repository.TaskStageRepository
	taskResult       *repository.TaskResultRepository
	apiKey           *repository.APIKeyRepository
	workItem         *repository.WorkItemRepository
	identityBinding  *repository.IdentityBindingRepository
	pullSecret       *repository.PullSecretRepository
	rbac             *rbac.Service
	db               *gorm.DB
}

// NewDBOrgResolver builds the production OrgResolver from a database handle.
func NewDBOrgResolver(db *gorm.DB) OrgResolver {
	org, team, project := repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db)
	return &dbOrgResolver{
		org:              org,
		project:          project,
		workspace:        repository.NewWorkspaceRepository(db),
		run:              repository.NewRunRepository(db),
		runTrigger:       repository.NewRunTriggerRepository(db),
		configVersion:    repository.NewConfigurationVersionRepository(db),
		stateVersion:     repository.NewStateVersionRepository(db),
		stateOutput:      repository.NewStateVersionOutputRepository(db),
		variable:         repository.NewVariableRepository(db),
		variableSet:      repository.NewVariableSetRepository(db),
		gitCredential:    repository.NewGitCredentialRepository(db),
		team:             team,
		rbac:             rbac.NewServiceWithTeams(org, team, project),
		agentPool:        repository.NewAgentPoolRepository(db),
		runner:           repository.NewRunnerRepository(db),
		vcsConnection:    repository.NewVCSConnectionRepository(db),
		oidcConfig:       repository.NewAzureOIDCConfigurationRepository(db),
		awsOIDCConfig:    repository.NewAWSOIDCConfigurationRepository(db),
		gcpOIDCConfig:    repository.NewGCPOIDCConfigurationRepository(db),
		vaultOIDCConfig:  repository.NewVaultOIDCConfigurationRepository(db),
		provider:         repository.NewProviderRepository(db),
		ansibleInventory: repository.NewAnsibleInventoryRepository(db),
		ansibleInvSource: repository.NewAnsibleInventorySourceRepository(db),
		ansibleInvSync:   repository.NewAnsibleInventorySyncRepository(db),
		ansibleNotifTpl:  repository.NewAnsibleNotificationRepository(db),
		ansibleCred:      repository.NewAnsibleCredentialRepository(db),
		ansibleCredType:  repository.NewAnsibleCredentialTypeRepository(db),
		ansiblePlaybook:  repository.NewAnsiblePlaybookRepository(db),
		ansibleJobTpl:    repository.NewAnsibleJobTemplateRepository(db),
		ansibleJobTplVar: repository.NewAnsibleJobTemplateVariableRepository(db),
		ansibleJob:       repository.NewAnsibleJobRepository(db),
		workItem:         repository.NewWorkItemRepository(db),
		identityBinding:  repository.NewIdentityBindingRepository(db),
		pullSecret:       repository.NewPullSecretRepository(db),
		db:               db,
		ansibleSchedule:  repository.NewAnsibleScheduleRepository(db),
		ansibleWorkflow:  repository.NewAnsibleWorkflowRepository(db),
		notificationCfg:  repository.NewNotificationConfigurationRepository(db),
		changeRequest:    repository.NewChangeRequestRepository(db),
		runTask:          repository.NewRunTaskRepository(db),
		workspaceTask:    repository.NewWorkspaceTaskRepository(db),
		taskStage:        repository.NewTaskStageRepository(db),
		taskResult:       repository.NewTaskResultRepository(db),
		apiKey:           repository.NewAPIKeyRepository(db),
	}
}

// parseRecordID parses the id of a record keyed by UUID. A malformed id names no record.
func parseRecordID(id string) (uuid.UUID, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("parsing the id: %w", gorm.ErrRecordNotFound)
	}
	return parsed, nil
}

// --- internal chaining helpers ---

func (r *dbOrgResolver) orgByProjectUUID(projectID uuid.UUID) (uuid.UUID, error) {
	p, err := r.project.GetByID(projectID)
	if err != nil {
		return uuid.Nil, err
	}
	return p.OrganizationID, nil
}

func (r *dbOrgResolver) orgByWorkspaceStr(workspaceID string) (uuid.UUID, error) {
	ws, err := r.workspace.GetByID(workspaceID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByProjectUUID(ws.ProjectID)
}

func (r *dbOrgResolver) orgByTeamUUID(teamID uuid.UUID) (uuid.UUID, error) {
	t, err := r.team.GetByID(teamID)
	if err != nil {
		return uuid.Nil, err
	}
	return t.OrganizationID, nil
}

func (r *dbOrgResolver) orgByInventoryUUID(invID uuid.UUID) (uuid.UUID, error) {
	inv, err := r.ansibleInventory.GetByID(invID)
	if err != nil {
		return uuid.Nil, err
	}
	return inv.OrganizationID, nil
}

func (r *dbOrgResolver) orgByJobTemplateUUID(jtID uuid.UUID) (uuid.UUID, error) {
	jt, err := r.ansibleJobTpl.GetByID(jtID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByProjectUUID(jt.ProjectID)
}

func (r *dbOrgResolver) orgByWorkflowUUID(wfID uuid.UUID) (uuid.UUID, error) {
	wf, err := r.ansibleWorkflow.GetByID(wfID)
	if err != nil {
		return uuid.Nil, err
	}
	return wf.OrganizationID, nil
}

// --- OrgResolver implementation ---

func (r *dbOrgResolver) ByOrgName(name string) (uuid.UUID, error) {
	o, err := r.org.GetByName(name)
	if err != nil {
		return uuid.Nil, err
	}
	return o.ID, nil
}

func (r *dbOrgResolver) ByOrgMembershipID(id string) (uuid.UUID, error) {
	memberID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	m, err := r.org.GetMemberByID(memberID)
	if err != nil {
		return uuid.Nil, err
	}
	return m.OrganizationID, nil
}

func (r *dbOrgResolver) ByProjectID(id string) (uuid.UUID, error) {
	projectID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByProjectUUID(projectID)
}

func (r *dbOrgResolver) ByWorkspaceID(id string) (uuid.UUID, error) {
	return r.orgByWorkspaceStr(id)
}

func (r *dbOrgResolver) ByRunID(id string) (uuid.UUID, error) {
	run, err := r.run.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(run.WorkspaceID)
}

// ByPreparationID resolves a preparation through the workspace of its configuration version.
func (r *dbOrgResolver) ByPreparationID(id string) (uuid.UUID, error) {
	var workspaces []string
	err := r.db.Model(&models.Preparation{}).
		Joins("JOIN configuration_versions v ON v.id = preparations.configuration_version_id").
		Where("preparations.id = ?", id).Limit(1).Pluck("v.workspace_id", &workspaces).Error
	if err != nil {
		return uuid.Nil, err
	}
	if len(workspaces) == 0 {
		return uuid.Nil, gorm.ErrRecordNotFound
	}
	return r.orgByWorkspaceStr(workspaces[0])
}

func (r *dbOrgResolver) ByRunTriggerID(id string) (uuid.UUID, error) {
	rt, err := r.runTrigger.GetStoredByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	// Resolve via the TARGET workspace (the trigger belongs to the org that owns the workspace it runs in).
	return r.orgByWorkspaceStr(rt.WorkspaceID)
}

func (r *dbOrgResolver) ByNotificationConfigID(id string) (uuid.UUID, error) {
	nc, err := r.notificationCfg.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	// A config is scoped to a workspace, a project or a team; resolve the org via whichever it is.
	if nc.WorkspaceID != nil {
		return r.orgByWorkspaceStr(*nc.WorkspaceID)
	}
	if nc.ProjectID != nil {
		return r.orgByProjectUUID(*nc.ProjectID)
	}
	if nc.TeamID != nil {
		return r.orgByTeamUUID(*nc.TeamID)
	}
	return uuid.Nil, gorm.ErrRecordNotFound
}

func (r *dbOrgResolver) ByChangeRequestID(id string) (uuid.UUID, error) {
	cr, err := r.changeRequest.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	// A change request is always scoped to exactly one workspace.
	return r.orgByWorkspaceStr(cr.WorkspaceID)
}

func (r *dbOrgResolver) ByRunTaskID(id string) (uuid.UUID, error) {
	t, err := r.runTask.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	// Run tasks carry their org directly.
	return t.OrganizationID, nil
}

func (r *dbOrgResolver) ByTaskStageID(id string) (uuid.UUID, error) {
	ts, err := r.taskStage.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	// A stage belongs to a run, which belongs to a workspace.
	run, err := r.run.GetByID(ts.RunID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(run.WorkspaceID)
}

func (r *dbOrgResolver) ByTaskResultID(id string) (uuid.UUID, error) {
	tr, err := r.taskResult.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.ByTaskStageID(tr.TaskStageID)
}

func (r *dbOrgResolver) ByTaskResultOutcomeID(id string) (uuid.UUID, error) {
	o, err := r.taskResult.GetOutcomeByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.ByTaskResultID(o.TaskResultID)
}

func (r *dbOrgResolver) ByConfigVersionID(id string) (uuid.UUID, error) {
	cv, err := r.configVersion.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(cv.WorkspaceID)
}

func (r *dbOrgResolver) ByStateVersionID(id string) (uuid.UUID, error) {
	sv, err := r.stateVersion.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(sv.WorkspaceID)
}

func (r *dbOrgResolver) ByStateVersionOutputID(id string) (uuid.UUID, error) {
	output, err := r.stateOutput.GetWithStateVersion(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(output.StateVersion.WorkspaceID)
}

func (r *dbOrgResolver) ByVariableID(id string) (uuid.UUID, error) {
	v, err := r.variable.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkspaceStr(v.WorkspaceID)
}

// ByGitCredentialID resolves a git credential or TFE SSH key to its organization.
func (r *dbOrgResolver) ByGitCredentialID(id string) (uuid.UUID, error) {
	c, err := r.gitCredential.GetByID(context.Background(), id)
	if errors.Is(err, repository.ErrGitCredentialNotFound) {
		return uuid.Nil, gorm.ErrRecordNotFound
	}
	if err != nil {
		return uuid.Nil, err
	}
	return c.OrganizationID, nil
}

func (r *dbOrgResolver) ByVariableSetID(id string) (uuid.UUID, error) {
	vs, err := r.variableSet.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return vs.OrganizationID, nil
}

func (r *dbOrgResolver) ByTeamID(id string) (uuid.UUID, error) {
	teamID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByTeamUUID(teamID)
}

func (r *dbOrgResolver) ByTeamWorkspaceAccessID(id string) (uuid.UUID, error) {
	accessID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	access, err := r.team.GetWorkspaceAccessByID(accessID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByTeamUUID(access.TeamID)
}

func (r *dbOrgResolver) ByTeamProjectAccessID(id string) (uuid.UUID, error) {
	accessID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	access, err := r.team.GetProjectAccessByID(accessID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByTeamUUID(access.TeamID)
}

func (r *dbOrgResolver) ByAgentPoolID(id string) (uuid.UUID, error) {
	poolID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	pool, err := r.agentPool.GetByID(poolID, false)
	if err != nil {
		return uuid.Nil, err
	}
	return pool.OrganizationID, nil
}

// ByAuthTokenID resolves an agent token (/authentication-tokens/:id, tfe_agent_token) to its
// organization via the backing api_key's OrganizationID.
func (r *dbOrgResolver) ByAuthTokenID(id string) (uuid.UUID, error) {
	tokenID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	key, err := r.apiKey.GetAgentToken(tokenID)
	if err != nil {
		return uuid.Nil, err
	}
	if key.OrganizationID == nil {
		return uuid.Nil, gorm.ErrRecordNotFound
	}
	return *key.OrganizationID, nil
}

func (r *dbOrgResolver) ByRunnerID(id string) (uuid.UUID, error) {
	runnerID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	runner, err := r.runner.GetByID(runnerID)
	if err != nil {
		return uuid.Nil, err
	}
	if runner.OrganizationID == nil {
		// A hosted runner belongs to no organization; no organization route reaches it.
		return uuid.Nil, fmt.Errorf("the launcher is a hosted launcher of no organization: %w", gorm.ErrRecordNotFound)
	}
	return *runner.OrganizationID, nil
}

func (r *dbOrgResolver) ByVCSConnectionID(id string) (uuid.UUID, error) {
	connID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.vcsConnection.OrganizationID(connID)
}

func (r *dbOrgResolver) ByOIDCConfigID(id string) (uuid.UUID, error) {
	// OIDC configurations share the /oidc-configurations/:id path across providers; resolve the
	// owning org by ID prefix (azoidc- / awsoidc- / gcpoidc-; extend as Vault lands).
	if strings.HasPrefix(id, "awsoidc-") {
		cfg, err := r.awsOIDCConfig.GetByID(id)
		if err != nil {
			return uuid.Nil, err
		}
		return cfg.OrganizationID, nil
	}
	if strings.HasPrefix(id, "gcpoidc-") {
		cfg, err := r.gcpOIDCConfig.GetByID(id)
		if err != nil {
			return uuid.Nil, err
		}
		return cfg.OrganizationID, nil
	}
	if strings.HasPrefix(id, "vaultoidc-") {
		cfg, err := r.vaultOIDCConfig.GetByID(id)
		if err != nil {
			return uuid.Nil, err
		}
		return cfg.OrganizationID, nil
	}
	cfg, err := r.oidcConfig.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return cfg.OrganizationID, nil
}

func (r *dbOrgResolver) ByRegistryProviderID(id string) (uuid.UUID, error) {
	provID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	provider, err := r.provider.GetByID(provID)
	if err != nil {
		return uuid.Nil, err
	}
	return provider.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsibleInventoryID(id string) (uuid.UUID, error) {
	invID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByInventoryUUID(invID)
}

func (r *dbOrgResolver) ByAnsibleHostID(id string) (uuid.UUID, error) {
	hostID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	host, err := r.ansibleInventory.GetHostByID(hostID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByInventoryUUID(host.InventoryID)
}

func (r *dbOrgResolver) ByAnsibleGroupID(id string) (uuid.UUID, error) {
	groupID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	group, err := r.ansibleInventory.GetGroupByID(groupID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByInventoryUUID(group.InventoryID)
}

func (r *dbOrgResolver) ByAnsibleInventorySourceID(id string) (uuid.UUID, error) {
	sourceID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	source, err := r.ansibleInvSource.GetByID(sourceID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByInventoryUUID(source.InventoryID)
}

func (r *dbOrgResolver) ByAnsibleCredentialID(id string) (uuid.UUID, error) {
	credID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	cred, err := r.ansibleCred.GetByID(credID)
	if err != nil {
		return uuid.Nil, err
	}
	return cred.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsibleCredentialTypeID(id string) (uuid.UUID, error) {
	typeID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	credentialType, err := r.ansibleCredType.GetByID(typeID)
	if err != nil {
		return uuid.Nil, err
	}
	return credentialType.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsiblePlaybookID(id string) (uuid.UUID, error) {
	pbID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	pb, err := r.ansiblePlaybook.GetByID(pbID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByProjectUUID(pb.ProjectID)
}

func (r *dbOrgResolver) ByAnsibleJobTemplateID(id string) (uuid.UUID, error) {
	jtID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByJobTemplateUUID(jtID)
}

func (r *dbOrgResolver) ByAnsibleJobTemplateVariableID(id string) (uuid.UUID, error) {
	v, err := r.ansibleJobTplVar.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByJobTemplateUUID(v.JobTemplateID)
}

// ByWorkItemID resolves a work item's organization, which it carries itself (#933, D2).
func (r *dbOrgResolver) ByWorkItemID(id string) (uuid.UUID, error) {
	item, err := r.workItem.GetByID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return item.OrganizationID, nil
}

// ByIdentityBindingID resolves an identity binding's organization, which it carries (#933, D8).
func (r *dbOrgResolver) ByIdentityBindingID(id string) (uuid.UUID, error) {
	bid, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	b, err := r.identityBinding.GetByID(bid)
	if err != nil {
		return uuid.Nil, err
	}
	return b.OrganizationID, nil
}

// ByPullSecretID resolves a pool pull Secret's organization, which it carries (#933, D8).
func (r *dbOrgResolver) ByPullSecretID(id string) (uuid.UUID, error) {
	pid, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	p, err := r.pullSecret.GetByID(pid)
	if err != nil {
		return uuid.Nil, err
	}
	return p.OrganizationID, nil
}

// ByRunImageID resolves a run image's organization, which it carries (#933, D6).
func (r *dbOrgResolver) ByRunImageID(id string) (uuid.UUID, error) {
	iid, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	var img models.RunImage
	if err := r.db.Select("organization_id").First(&img, "id = ?", iid).Error; err != nil {
		return uuid.Nil, err
	}
	return img.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsibleJobID(id string) (uuid.UUID, error) {
	jobID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	job, err := r.ansibleJob.GetByID(jobID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByProjectUUID(job.ProjectID)
}

func (r *dbOrgResolver) ByAnsibleScheduleID(id string) (uuid.UUID, error) {
	schedID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	sched, err := r.ansibleSchedule.GetByID(schedID)
	if err != nil {
		return uuid.Nil, err
	}
	return sched.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsibleWorkflowID(id string) (uuid.UUID, error) {
	wfID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkflowUUID(wfID)
}

func (r *dbOrgResolver) ByAnsibleWorkflowNodeID(id string) (uuid.UUID, error) {
	nodeID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	node, err := r.ansibleWorkflow.GetNodeByID(nodeID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkflowUUID(node.WorkflowID)
}

func (r *dbOrgResolver) ByAnsibleWorkflowEdgeID(id string) (uuid.UUID, error) {
	edgeID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	edge, err := r.ansibleWorkflow.GetEdgeByID(edgeID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkflowUUID(edge.WorkflowID)
}

func (r *dbOrgResolver) ByAnsibleInventorySyncID(id string) (uuid.UUID, error) {
	syncID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	sync, err := r.ansibleInvSync.GetByID(syncID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByInventoryUUID(sync.InventoryID)
}

func (r *dbOrgResolver) ByAnsibleNotificationTemplateID(id string) (uuid.UUID, error) {
	tplID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	tpl, err := r.ansibleNotifTpl.GetByID(tplID)
	if err != nil {
		return uuid.Nil, err
	}
	return tpl.OrganizationID, nil
}

func (r *dbOrgResolver) ByAnsibleWorkflowJobID(id string) (uuid.UUID, error) {
	jobID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	job, err := r.ansibleWorkflow.GetWorkflowJobByID(jobID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkflowUUID(job.WorkflowID)
}

func (r *dbOrgResolver) ByAnsibleWorkflowNodeJobID(id string) (uuid.UUID, error) {
	nodeJobID, err := parseRecordID(id)
	if err != nil {
		return uuid.Nil, err
	}
	nodeJob, err := r.ansibleWorkflow.GetNodeJobByID(nodeJobID)
	if err != nil {
		return uuid.Nil, err
	}
	job, err := r.ansibleWorkflow.GetWorkflowJobByID(nodeJob.WorkflowJobID)
	if err != nil {
		return uuid.Nil, err
	}
	return r.orgByWorkflowUUID(job.WorkflowID)
}

func (r *dbOrgResolver) UserInOrg(userID, orgID uuid.UUID) (bool, error) {
	return r.org.UserInOrg(userID, orgID)
}

func (r *dbOrgResolver) OrgDisallowsUserTokens(orgID uuid.UUID) (bool, error) {
	o, err := r.org.GetByID(orgID)
	if err != nil {
		return false, err
	}
	return !o.UserTokensAllowed(), nil
}

// UserIsOrgOwner mirrors rbac.Service.IsOrgOwner without importing the rbac service into middleware.
// Membership itself (UserInOrg) is checked by the caller before this exemption matters.
func (r *dbOrgResolver) UserIsOrgOwner(userID, orgID uuid.UUID) (bool, error) {
	teams, err := r.team.GetTeamsByUserID(userID, orgID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(teams, func(t models.Team) bool { return t.Name == models.TeamNameOwners }), nil
}

func (r *dbOrgResolver) UserSeesTeamRecord(ctx context.Context, userID uuid.UUID, record teamRecord, id string) (bool, error) {
	if record == recordNotificationConfig {
		config, err := r.notificationCfg.GetByID(id)
		if err != nil {
			return false, err
		}
		switch {
		case config.WorkspaceID != nil:
			workspace, err := r.workspace.GetByID(*config.WorkspaceID)
			if err != nil {
				return false, err
			}
			return r.rbac.CheckWorkspacePermission(ctx, userID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
		case config.ProjectID != nil:
			return r.rbac.CheckResourcePermission(ctx, userID, rbac.ResourceTypeProject, config.ProjectID.String(), rbac.PermissionProjectRead, config.ProjectID)
		case config.TeamID != nil:
			team, err := r.team.GetByID(*config.TeamID)
			if err != nil {
				return false, err
			}
			return r.rbac.SeesTeam(ctx, userID, team)
		}
		return false, nil
	}
	team, err := r.teamOfRecord(record, id)
	if err != nil {
		return false, err
	}
	return r.rbac.SeesTeam(ctx, userID, team)
}

func (r *dbOrgResolver) CheckTeamRecordReads(ctx context.Context, userID uuid.UUID, record teamRecord) error {
	orgs, err := r.org.ListByUser(userID)
	if err != nil {
		return fmt.Errorf("listing the user's organizations: %w", err)
	}
	if len(orgs) == 0 {
		return nil
	}
	secret := &models.Team{ID: uuid.New(), OrganizationID: orgs[0].ID, Visibility: "secret"}
	if _, err := r.rbac.SeesTeam(ctx, userID, secret); err != nil {
		return err
	}
	if record != recordNotificationConfig {
		return nil
	}
	projects, _, err := r.project.ListByOrganization(orgs[0].ID, 1, 0)
	if err != nil {
		return fmt.Errorf("listing the organization's projects: %w", err)
	}
	if len(projects) == 0 {
		return nil
	}
	_, err = r.rbac.CheckWorkspacePermission(ctx, userID, uuid.NewString(), rbac.PermissionWorkspaceRead, projects[0].ID)
	return err
}

// teamOfRecord loads the team that the record is, or whose access it is.
func (r *dbOrgResolver) teamOfRecord(record teamRecord, id string) (*models.Team, error) {
	recordID, err := parseRecordID(id)
	if err != nil {
		return nil, err
	}
	switch record {
	case recordTeam:
		return r.team.GetByID(recordID)
	case recordTeamWorkspaceAccess:
		access, err := r.team.GetWorkspaceAccessByID(recordID)
		if err != nil {
			return nil, err
		}
		return &access.Team, nil
	case recordTeamProjectAccess:
		access, err := r.team.GetProjectAccessByID(recordID)
		if err != nil {
			return nil, err
		}
		return &access.Team, nil
	case noTeamRecord, recordNotificationConfig:
	}
	return nil, fmt.Errorf("unknown team record %d", record)
}
