// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/gitcredential"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

type MovePair[T any] struct {
	Before T `json:"before"`
	After  T `json:"after"`
}

type MoveNames struct {
	Lost   []string `json:"lost"`
	Gained []string `json:"gained"`
}

type MoveTeamAccess struct {
	Name string `json:"name"`
	MovePair[map[string]string]
}

type MoveCredentialRoute struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	MovePair[string]
}

type MoveSetting struct {
	Name string `json:"name"`
	MovePair[MoveSettingValue]
}

type MoveSettingValue struct {
	Value   any    `json:"value"`
	Level   string `json:"level"`
	Name    string `json:"name,omitempty"`
	Setting string `json:"setting,omitempty"`
}

type MoveIdentity struct {
	SubjectPrefix     MovePair[string]            `json:"subject-prefix"`
	ProjectClaims     map[string]MovePair[string] `json:"project-claims"`
	PlatformVariables map[string]MovePair[string] `json:"platform-variables"`
}

type ProjectMovePreview struct {
	WorkspaceVersion        string                    `json:"workspace-version,omitempty"`
	SourceProjectID         string                    `json:"source-project-id"`
	DestinationProjectID    string                    `json:"destination-project-id"`
	Teams                   []MoveTeamAccess          `json:"teams"`
	ProjectKeys             MovePair[map[string]int]  `json:"project-keys"`
	VariableSets            MoveNames                 `json:"variable-sets"`
	DetachedVariableSets    []string                  `json:"detached-variable-sets"`
	Variables               []variable.VariableChange `json:"variables"`
	GitCredentials          MoveNames                 `json:"git-credentials"`
	GitCredentialRoutes     []MoveCredentialRoute     `json:"git-credential-routes"`
	Settings                []MoveSetting             `json:"settings"`
	Identity                MoveIdentity              `json:"identity"`
	InboundTriggers         []string                  `json:"inbound-triggers"`
	OutboundTriggers        []string                  `json:"outbound-triggers"`
	Tags                    MoveNames                 `json:"tags"`
	Notifications           MoveNames                 `json:"notifications"`
	ChangeRequestRecipients MoveNames                 `json:"change-request-recipients"`
	Blockers                []ProjectMoveBlocker      `json:"blockers"`
}

// ProjectMoveConsequences compares an authorized source and destination for the same workspace.
// Only names, identifiers and safe effective settings leave the resolvers.
func ProjectMoveConsequences(db *gorm.DB, source, proposed *models.Workspace, keyring *crypto.Keyring, allowedRegistries []string) (ProjectMovePreview, error) {
	blockers, err := ProjectMoveBlockers(db, proposed, allowedRegistries)
	if err != nil {
		return ProjectMovePreview{}, err
	}
	out, err := DescribeProjectMove(db, source, proposed, keyring)
	out.Blockers = blockers
	return out, err
}

// DescribeProjectMove reads the consequences after the caller has checked blockers.
func DescribeProjectMove(db *gorm.DB, source, proposed *models.Workspace, keyring *crypto.Keyring) (ProjectMovePreview, error) {
	out := ProjectMovePreview{
		SourceProjectID: source.ProjectID.String(), DestinationProjectID: proposed.ProjectID.String(),
		DetachedVariableSets: []string{},
		Blockers:             []ProjectMoveBlocker{},
	}
	before, err := readProjectMoveSide(db, source)
	if err != nil {
		return out, err
	}
	after, err := readProjectMoveSide(db, proposed)
	if err != nil {
		return out, err
	}
	out.Teams = moveTeamDifferences(before.teams, after.teams)
	out.ProjectKeys = MovePair[map[string]int]{before.keys, after.keys}
	out.VariableSets = moveNameDifferences(before.setNames, after.setNames)
	for _, set := range before.sets {
		if source.ProjectID != proposed.ProjectID && set.ProjectID != nil && *set.ProjectID == source.ProjectID &&
			slices.ContainsFunc(set.Workspaces, func(ws models.Workspace) bool { return ws.ID == source.ID }) {
			out.DetachedVariableSets = append(out.DetachedVariableSets, set.Name)
		}
	}
	slices.Sort(out.DetachedVariableSets)
	vars := variable.NewServiceWithKeyring(repository.NewVariableRepository(db), nil, nil, nil, keyring)
	out.Variables, err = vars.WorkspaceVariableChanges(db.Statement.Context, source, proposed, before.sets, after.sets)
	if err != nil {
		return out, err
	}
	out.GitCredentials = moveNameDifferences(before.credentialNames, after.credentialNames)
	out.GitCredentialRoutes = moveGitCredentialRoutes(before.credentials, after.credentials)
	out.Tags = moveNameDifferences(before.tags, after.tags)
	out.Notifications = moveNameDifferences(before.notifications, after.notifications)
	out.ChangeRequestRecipients = moveNameDifferences(before.recipients, after.recipients)
	out.Settings, err = moveSettings(db, source, proposed)
	if err != nil {
		return out, err
	}
	out.Identity = moveIdentity(source, proposed)

	triggers := repository.NewRunTriggerRepository(db)
	inbound, err := triggers.ListInbound(source.ID)
	if err != nil {
		return out, fmt.Errorf("reading inbound run triggers: %w", err)
	}
	out.InboundTriggers = make([]string, 0, len(inbound))
	for _, trigger := range inbound {
		out.InboundTriggers = append(out.InboundTriggers, trigger.Sourceable.Name)
	}
	outbound, err := triggers.ListOutbound(source.ID)
	if err != nil {
		return out, fmt.Errorf("reading outbound run triggers: %w", err)
	}
	out.OutboundTriggers = make([]string, 0, len(outbound))
	for _, trigger := range outbound {
		out.OutboundTriggers = append(out.OutboundTriggers, trigger.Workspace.Name)
	}
	slices.Sort(out.InboundTriggers)
	slices.Sort(out.OutboundTriggers)
	return out, nil
}

type projectMoveSide struct {
	teams           []rbac.WorkspaceTeamLevels
	keys            map[string]int
	sets            []models.VariableSet
	setNames        map[string]string
	credentials     []models.GrantedGitCredential
	credentialNames map[string]string
	tags            map[string]string
	notifications   map[string]string
	recipients      map[string]string
}

func readProjectMoveSide(db *gorm.DB, ws *models.Workspace) (projectMoveSide, error) {
	ctx := db.Statement.Context
	orgID := ws.Project.OrganizationID
	side := projectMoveSide{
		keys: map[string]int{}, setNames: map[string]string{}, credentialNames: map[string]string{},
		tags: map[string]string{}, notifications: map[string]string{}, recipients: map[string]string{},
	}
	permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	var err error
	side.teams, err = permissions.WorkspaceAccessLevels(ctx, orgID, ws.ProjectID, ws.ID)
	if err != nil {
		return side, err
	}
	var keys []models.APIKey
	if err := db.Select("kind", "organization_id", "scopes").Where(
		"organization_id = ? AND project_id = ? AND kind = ? AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)",
		orgID, ws.ProjectID, models.APIKeyKindOrg).Find(&keys).Error; err != nil {
		return side, fmt.Errorf("reading project key levels: %w", err)
	}
	for i := range keys {
		if level := rbac.KeyLevel(&keys[i]); level != "" {
			side.keys[level]++
		}
	}
	side.sets, err = repository.NewVariableSetRepository(db).ListForWorkspaceProject(ws.ID, orgID, ws.ProjectID)
	if err != nil {
		return side, err
	}
	for _, set := range side.sets {
		side.setNames[set.ID] = set.Name
	}
	side.credentials, err = repository.NewGitCredentialRepository(db).GrantedForWorkspaceProject(ctx, orgID, ws.ProjectID, ws.ID, ws.SSHKeyID)
	if err != nil {
		return side, err
	}
	for _, grant := range side.credentials {
		side.credentialNames[grant.Credential.ID] = grant.Credential.Name
	}

	tagRepo := repository.NewTagBindingRepository(db)
	tags, err := tagRepo.ListByProject(ws.ProjectID)
	if err != nil {
		return side, fmt.Errorf("reading inherited tags: %w", err)
	}
	for _, tag := range tags {
		side.tags[tag.Key] = tag.Key + "=" + tag.Value
	}
	own, err := tagRepo.ListByWorkspace(ws.ID)
	if err != nil {
		return side, fmt.Errorf("reading workspace tags: %w", err)
	}
	for _, tag := range own {
		delete(side.tags, tag.Key)
	}

	notifications := repository.NewNotificationConfigurationRepository(db)
	configs, err := notifications.ListEnabledByProject(ws.ProjectID)
	if err != nil {
		return side, fmt.Errorf("reading project notifications: %w", err)
	}
	for _, config := range configs {
		side.notifications[config.ID] = config.Name
	}
	audience, err := permissions.ListTeamsWithWorkspaceAccess(ctx, orgID, ws.ProjectID, ws.ID)
	if err != nil {
		return side, err
	}
	for _, team := range audience {
		configs, err := notifications.ListEnabledByTeam(team.TeamID)
		if err != nil {
			return side, fmt.Errorf("reading change request notifications: %w", err)
		}
		for _, config := range configs {
			if slices.Contains(config.Triggers, models.NotificationTriggerChangeRequestCreated) {
				side.recipients[team.TeamID.String()] = team.TeamName
				break
			}
		}
	}
	return side, nil
}

func moveNameDifferences(before, after map[string]string) MoveNames {
	out := MoveNames{Lost: []string{}, Gained: []string{}}
	for id, name := range before {
		if other, ok := after[id]; !ok || other != name {
			out.Lost = append(out.Lost, name)
		}
	}
	for id, name := range after {
		if other, ok := before[id]; !ok || other != name {
			out.Gained = append(out.Gained, name)
		}
	}
	slices.Sort(out.Lost)
	slices.Sort(out.Gained)
	return out
}

func moveTeamDifferences(before, after []rbac.WorkspaceTeamLevels) []MoveTeamAccess {
	teams := map[uuid.UUID]MoveTeamAccess{}
	for _, team := range before {
		teams[team.TeamID] = MoveTeamAccess{team.TeamName, MovePair[map[string]string]{team.Levels, map[string]string{}}}
	}
	for _, team := range after {
		current, ok := teams[team.TeamID]
		if !ok {
			current = MoveTeamAccess{team.TeamName, MovePair[map[string]string]{Before: map[string]string{}}}
		}
		current.After = team.Levels
		teams[team.TeamID] = current
	}
	out := slices.AppendSeq(make([]MoveTeamAccess, 0, len(teams)), maps.Values(teams))
	slices.SortFunc(out, func(a, b MoveTeamAccess) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func moveGitCredentialRoutes(before, after []models.GrantedGitCredential) []MoveCredentialRoute {
	requests := map[gitcredential.Request]bool{}
	for _, grants := range [][]models.GrantedGitCredential{before, after} {
		for _, grant := range grants {
			cred := grant.Credential
			req, err := gitcredential.NormalizeRequest(cred.Protocol(), cred.Host, cred.PathPrefix)
			if err == nil {
				requests[req] = true
			}
		}
	}
	out := []MoveCredentialRoute{}
	for request := range requests {
		old, _ := gitcredential.Select(request, before)
		newGrant, _ := gitcredential.Select(request, after)
		if old.Credential.ID != newGrant.Credential.ID {
			out = append(out, MoveCredentialRoute{request.Protocol, request.Host, request.Path, MovePair[string]{old.Credential.Name, newGrant.Credential.Name}})
		}
	}
	slices.SortFunc(out, func(a, b MoveCredentialRoute) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Protocol, b.Protocol))
	})
	return out
}

func moveSettings(db *gorm.DB, before, after *models.Workspace) ([]MoveSetting, error) {
	installation := repository.InstallationTofuVersion(db)
	timeouts := settings.RunTimeoutLimits(os.Getenv)
	setting := func(name string, before, after MoveSettingValue) MoveSetting {
		return MoveSetting{name, MovePair[MoveSettingValue]{before, after}}
	}
	beforeResources, err := moveResourceSettings(db, before)
	if err != nil {
		return nil, err
	}
	afterResources, err := moveResourceSettings(db, after)
	if err != nil {
		return nil, err
	}
	beforeVersion, err := moveEngineVersion(db, before, installation)
	if err != nil {
		return nil, err
	}
	afterVersion, err := moveEngineVersion(db, after, installation)
	if err != nil {
		return nil, err
	}
	deploymentLock, err := settings.DeploymentProviderLockMode(os.Getenv)
	if err != nil {
		deploymentLock = settings.ProviderLockReadonly
	}
	lockMode := func(ws *models.Workspace) MoveSettingValue {
		return moveSettingValue(settings.EffectiveProviderLockMode(deploymentLock,
			ws.Project.Organization.ProviderLockMode, ws.Project.ProviderLockMode, ws.ProviderLockMode))
	}
	return []MoveSetting{
		setting("execution-target", beforeResources.execution, afterResources.execution),
		setting("engine-version", beforeVersion, afterVersion),
		setting("provider-lock-mode", lockMode(before), lockMode(after)),
		setting("run-timeout", moveSettingValue(settings.EffectiveWorkspaceRunTimeout(before, timeouts)), moveSettingValue(settings.EffectiveWorkspaceRunTimeout(after, timeouts))),
		setting("run-image", beforeResources.image, afterResources.image),
		setting("identity-binding", beforeResources.identity, afterResources.identity),
	}, nil
}

func moveEngineVersion(db *gorm.DB, ws *models.Workspace, installation string) (MoveSettingValue, error) {
	decision, err := settings.DecideTofuVersion(db.Statement.Context, ws, installation, func(ctx context.Context) ([]models.TofuVersion, error) {
		return repository.EligibleTofuVersions(ctx, db)
	})
	if err != nil {
		return MoveSettingValue{}, err
	}
	result := MoveSettingValue{Level: string(decision.Level), Setting: decision.Setting}
	if decision.Version != "" {
		result.Value = decision.Version
	}
	return result, nil
}

type resourceSettings struct {
	execution MoveSettingValue
	image     MoveSettingValue
	identity  MoveSettingValue
}

func moveResourceSettings(db *gorm.DB, ws *models.Workspace) (resourceSettings, error) {
	execution := settings.EffectiveExecution(ws)
	image := settings.EffectiveWorkspaceRunImage(ws)
	identity := settings.EffectiveWorkspaceIdentity(ws)
	out := resourceSettings{
		execution: moveSettingValue(execution),
		image:     moveSettingValue(image),
		identity:  moveSettingValue(identity),
	}
	out.execution.Value = map[string]any{"mode": execution.Value.Mode, "pool-id": execution.Value.PoolID}
	for _, ref := range []struct {
		setting string
		id      *uuid.UUID
		model   any
		value   *MoveSettingValue
	}{
		{"agent pool", execution.Value.PoolID, &models.AgentPool{}, &out.execution},
		{"run image", image.Value, &models.RunImage{}, &out.image},
		{"identity binding", identity.Value, &models.IdentityBinding{}, &out.identity},
	} {
		if ref.id == nil {
			continue
		}
		var resource struct{ Name string }
		if err := db.Model(ref.model).Select("name").Where("organization_id = ? AND id = ?", ws.Project.OrganizationID, *ref.id).
			Limit(1).Find(&resource).Error; err != nil {
			return out, fmt.Errorf("reading the %s name: %w", ref.setting, err)
		}
		ref.value.Name = resource.Name
	}
	return out, nil
}

func moveSettingValue[T any](r settings.Resolved[T]) MoveSettingValue {
	return MoveSettingValue{Value: r.Value, Level: string(r.Level)}
}

func moveIdentity(before, after *models.Workspace) MoveIdentity {
	prefix := func(w *models.Workspace) string {
		return oidc.WorkspaceSubjectPrefix(w.Project.Organization.Name, w.Project.Name, w.Name)
	}
	oldEnv, newEnv := variable.PlatformVariables(before), variable.PlatformVariables(after)
	platform := map[string]MovePair[string]{}
	for _, key := range []string{"TF_PROJECT_NAME", "TF_PROJECT_ID", "TFC_PROJECT_NAME", "TFC_PROJECT_ID"} {
		if oldEnv[key] != newEnv[key] {
			platform[key] = MovePair[string]{oldEnv[key], newEnv[key]}
		}
	}
	return MoveIdentity{
		SubjectPrefix: MovePair[string]{prefix(before), prefix(after)},
		ProjectClaims: map[string]MovePair[string]{
			"terraform_project_name": {before.Project.Name, after.Project.Name},
			"stackweaver_project_id": {before.ProjectID.String(), after.ProjectID.String()},
		},
		PlatformVariables: platform,
	}
}
