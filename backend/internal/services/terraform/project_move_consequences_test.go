// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

func TestProjectMoveConsequences(t *testing.T) {
	t.Setenv("STACKWEAVER_PROVIDER_LOCK_MODE_DEFAULT", "update")
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	create := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	org := &models.Organization{Name: "move-preview-" + uuid.NewString()[:8]}
	create(org)
	source := &models.Project{OrganizationID: org.ID, Name: "source", TofuVersion: "1.11.0", RunTimeout: 1800}
	destination := &models.Project{OrganizationID: org.ID, Name: "destination", TofuVersion: "1.12.0", RunTimeout: 2400, ProviderLockMode: "readonly"}
	create(source)
	create(destination)
	pool := &models.AgentPool{OrganizationID: org.ID, Name: "target runners", OrganizationScoped: true}
	create(pool)
	image := &models.RunImage{OrganizationID: org.ID, Kind: models.RunImageKindTofu, Name: "target image", Image: "example.test/tofu:latest"}
	create(image)
	binding := &models.IdentityBinding{OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "target cloud identity", Mechanism: models.IdentityMechanismAWSIRSA, ServiceAccount: "test"}
	create(binding)
	destination.DefaultExecutionMode, destination.DefaultAgentPoolID = "agent", &pool.ID
	destination.TofuRunImageID, destination.IdentityBindingID = &image.ID, &binding.ID

	ws := &models.Workspace{ProjectID: source.ID, Name: "moving"}
	upstream := &models.Workspace{ProjectID: source.ID, Name: "upstream"}
	downstream := &models.Workspace{ProjectID: destination.ID, Name: "downstream"}
	create(ws)
	create(upstream)
	create(downstream)
	create(&models.RunTrigger{WorkspaceID: ws.ID, SourceableID: upstream.ID})
	create(&models.RunTrigger{WorkspaceID: downstream.ID, SourceableID: ws.ID})

	const variableCanary = "variable-value-canary"
	const secretCanary = "credential-secret-canary"
	const endpointCanary = "https://example.test/endpoint-canary"
	const signingCanary = "signing-secret-canary"
	key := []byte("0123456789abcdef0123456789abcdef")
	cipher := variable.NewServiceWithVariableSetsAndWorkspace(nil, nil, nil, key)
	encrypted, err := cipher.Encrypt(variableCanary)
	if err != nil {
		t.Fatal(err)
	}
	oldSet := &models.VariableSet{OrganizationID: org.ID, Name: "source-set", ProjectID: &source.ID}
	newSet := &models.VariableSet{OrganizationID: org.ID, Name: "destination-set", Priority: true}
	global := &models.VariableSet{OrganizationID: org.ID, Name: "shared-global", Global: true}
	create(oldSet)
	create(newSet)
	create(global)
	create(&models.VariableSetWorkspace{VariableSetID: oldSet.ID, WorkspaceID: ws.ID})
	create(&models.VariableSetProject{VariableSetID: newSet.ID, ProjectID: destination.ID})
	create(&models.VariableSetVariable{VariableSetID: oldSet.ID, Key: "region", Value: variableCanary + "-old"})
	create(&models.VariableSetVariable{VariableSetID: newSet.ID, Key: "region", Value: encrypted, Sensitive: true})
	create(&models.VariableSetVariable{VariableSetID: global.ID, Key: "region", Value: variableCanary + "-global"})
	create(&models.Variable{WorkspaceID: ws.ID, Key: "region", Category: "terraform", Value: variableCanary + "-workspace"})
	// These priority sets keep applying. Moving changes which of them wins because
	// only the source project also has the direct set named z-priority attached.
	oldPriority := &models.VariableSet{OrganizationID: org.ID, Name: "z-priority", Priority: true}
	newPriority := &models.VariableSet{OrganizationID: org.ID, Name: "a-priority", Priority: true}
	create(oldPriority)
	create(newPriority)
	create(&models.VariableSetWorkspace{VariableSetID: oldPriority.ID, WorkspaceID: ws.ID})
	create(&models.VariableSetWorkspace{VariableSetID: newPriority.ID, WorkspaceID: ws.ID})
	create(&models.VariableSetProject{VariableSetID: oldPriority.ID, ProjectID: source.ID})
	create(&models.VariableSetVariable{VariableSetID: oldPriority.ID, Key: "priority", Value: variableCanary + "-old-priority"})
	create(&models.VariableSetVariable{VariableSetID: newPriority.ID, Key: "priority", Value: variableCanary + "-new-priority"})
	for _, p := range []*models.Project{source, destination} {
		cred := &models.GitCredential{
			OrganizationID: org.ID, Name: p.Name + "-git", Kind: models.GitCredentialKindHTTPSToken,
			Host: "git.example.test", PathPrefix: "owner/modules", EncryptedSecret: secretCanary,
		}
		create(cred)
		create(&models.GitCredentialProject{GitCredentialID: cred.ID, ProjectID: p.ID})
		create(&models.TagBinding{ProjectID: &p.ID, Key: "location", Value: p.Name})
		create(&models.NotificationConfiguration{
			ProjectID: &p.ID, Name: p.Name + "-hook", Destination: models.NotificationDestinationGeneric,
			Enabled: true, URL: endpointCanary, Token: signingCanary, Triggers: []string{models.NotificationTriggerCreated},
		})
	}
	team := &models.Team{OrganizationID: org.ID, Name: "changing-team"}
	newTeam := &models.Team{OrganizationID: org.ID, Name: "new-team"}
	create(team)
	create(newTeam)
	read, write := "read", "write"
	create(&models.TeamProjectAccess{TeamID: team.ID, ProjectID: source.ID, Access: &read})
	create(&models.TeamProjectAccess{TeamID: team.ID, ProjectID: destination.ID, Access: &write})
	create(&models.TeamProjectAccess{TeamID: newTeam.ID, ProjectID: destination.ID, Access: &read})
	create(&models.NotificationConfiguration{
		TeamID: &newTeam.ID, Name: "team-hook", Destination: models.NotificationDestinationGeneric,
		Enabled: true, URL: endpointCanary, Token: signingCanary, Triggers: []string{models.NotificationTriggerChangeRequestCreated},
	})
	for i, p := range []*models.Project{source, destination} {
		level := []string{"read", "write"}[i]
		create(&models.APIKey{
			OrganizationID: &org.ID, ProjectID: &p.ID, Kind: models.APIKeyKindOrg, Name: p.Name + "-key",
			KeyHash: uuid.NewString(), KeyPrefix: p.Name, Scopes: []string{"project:" + p.ID.String() + ":" + level},
		})
	}

	before, after := *ws, *ws
	before.Project, after.Project, after.ProjectID = *source, *destination, destination.ID
	before.Project.Organization, after.Project.Organization = *org, *org
	keyring, err := crypto.NewCryptoService(key)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := ProjectMoveConsequences(db.WithContext(t.Context()), &before, &after, keyring, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(label string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %+v, want %+v", label, got, want)
		}
	}
	check("source project", preview.SourceProjectID, source.ID.String())
	check("destination project", preview.DestinationProjectID, destination.ID.String())
	check("variable sets", preview.VariableSets, MoveNames{[]string{"source-set"}, []string{"destination-set"}})
	check("detached sets", preview.DetachedVariableSets, []string{"source-set"})
	check("variables", preview.Variables, []variable.VariableChange{
		{Key: "priority", Category: "terraform"}, {Key: "region", Category: "terraform", Sensitive: true},
	})
	check("Git credentials", preview.GitCredentials, MoveNames{[]string{"source-git"}, []string{"destination-git"}})
	check("Git credential routes", preview.GitCredentialRoutes, []MoveCredentialRoute{{
		Protocol: "https", Host: "git.example.test", Path: "owner/modules", MovePair: MovePair[string]{"source-git", "destination-git"},
	}})
	check("inbound triggers", preview.InboundTriggers, []string{"upstream"})
	check("outbound triggers", preview.OutboundTriggers, []string{"downstream"})
	check("tags", preview.Tags, MoveNames{[]string{"location=source"}, []string{"location=destination"}})
	check("project notifications", preview.Notifications, MoveNames{[]string{"source-hook"}, []string{"destination-hook"}})
	check("change request recipients", preview.ChangeRequestRecipients, MoveNames{[]string{}, []string{"new-team"}})
	check("project key levels", preview.ProjectKeys, MovePair[map[string]int]{map[string]int{"read": 1}, map[string]int{"write": 1}})
	i := slices.IndexFunc(preview.Teams, func(team MoveTeamAccess) bool { return team.Name == "changing-team" })
	if i < 0 {
		t.Error("changing team is absent")
	} else {
		check("team workspace before", preview.Teams[i].Before["workspace"], "read")
		check("team runs after", preview.Teams[i].After["runs"], "apply")
	}
	check("identity prefix", preview.Identity.SubjectPrefix,
		MovePair[string]{"organization:" + org.Name + ":project:source:workspace:moving", "organization:" + org.Name + ":project:destination:workspace:moving"})
	check("identity project claim", preview.Identity.ProjectClaims["stackweaver_project_id"], MovePair[string]{source.ID.String(), destination.ID.String()})
	check("platform project name", preview.Identity.PlatformVariables["TF_PROJECT_NAME"], MovePair[string]{"source", "destination"})
	for name, want := range map[string]any{
		"engine-version": "1.12.0", "provider-lock-mode": "readonly", "run-timeout": 2400, "run-image": &image.ID, "identity-binding": &binding.ID,
		"execution-target": map[string]any{"mode": "agent", "pool-id": &pool.ID},
	} {
		i := slices.IndexFunc(preview.Settings, func(setting MoveSetting) bool { return setting.Name == name })
		if i < 0 {
			t.Errorf("setting %s is absent", name)
			continue
		}
		check(name+" value", preview.Settings[i].After.Value, want)
		check(name+" level", preview.Settings[i].After.Level, "project")
	}
	t.Run("shows an unmatched workspace engine version", func(t *testing.T) {
		proposed := after
		proposed.TofuVersion = ">= 99999.0.0"
		settings, err := moveSettings(db.WithContext(t.Context()), &before, &proposed)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(settings, func(setting MoveSetting) bool { return setting.Name == "engine-version" })
		if i < 0 {
			t.Fatal("engine-version is absent")
		}
		check("source engine version", settings[i].Before.Value, "1.11.0")
		check("destination engine version", settings[i].After.Value, nil)
	})
	if len(preview.Blockers) != 0 {
		t.Errorf("blockers = %v, want none", preview.Blockers)
	}
	wire, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Settings []struct {
			Name  string
			After struct {
				Name string
			}
		}
	}
	if err := json.Unmarshal(wire, &response); err != nil {
		t.Fatal(err)
	}
	for _, setting := range response.Settings {
		switch setting.Name {
		case "execution-target":
			check("pool name", setting.After.Name, pool.Name)
		case "run-image":
			check("run image name", setting.After.Name, image.Name)
		case "identity-binding":
			check("identity binding name", setting.After.Name, binding.Name)
		}
	}
	for _, canary := range []string{variableCanary, secretCanary, endpointCanary, signingCanary} {
		if strings.Contains(string(wire), canary) {
			t.Error("the preview discloses a private fixture value")
		}
	}
}
