// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	terraformHandlers "github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func TestPatchBodyID(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	if redisDB := os.Getenv("TEST_REDIS_DB"); redisDB != "" {
		t.Setenv("REDIS_DB", redisDB)
	} else {
		t.Setenv("REDIS_HOST", "127.0.0.1")
		t.Setenv("REDIS_PORT", "1")
	}
	db, err := dbtest.Open(t, dsn, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	poolDB := db
	db = db.Begin()
	if db.Error != nil {
		t.Fatal(db.Error)
	}
	t.Cleanup(func() {
		if err := db.Rollback().Error; err != nil {
			t.Error(err)
		}
	})

	seed := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}
	suffix := uuid.NewString()[:8]
	user := &models.User{ZitadelSubject: "patch-id-" + suffix, Email: "patch-id-" + suffix + "@test.local"}
	org := &models.Organization{Name: "patch-id-" + suffix}
	seed(user, org)
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "project"}
	member := &models.OrganizationMember{OrganizationID: org.ID, UserID: user.ID}
	seed(owners, project, member,
		&models.TeamMember{TeamID: owners.ID, UserID: user.ID})
	// A tool and the working directory it writes, so that its settings can be changed.
	workspace := &models.Workspace{
		ID: "ws-" + suffix, ProjectID: project.ID, Name: "workspace",
		PreparationTool: "cdk-terrain", WorkingDirectory: "cdktf.out/stacks/network",
	}
	inventory := &models.AnsibleInventory{OrganizationID: org.ID, ProjectID: &project.ID, Name: "inventory"}
	playbook := &models.AnsiblePlaybook{ProjectID: project.ID, Name: "playbook"}
	set := &models.VariableSet{OrganizationID: org.ID, Name: "set", Description: "original"}
	otherSet := &models.VariableSet{OrganizationID: org.ID, Name: "other", Description: "sibling"}
	otherWorkspace := &models.Workspace{ID: "ws-other-" + suffix, ProjectID: project.ID, Name: "other-workspace"}
	seed(workspace, otherWorkspace, inventory, playbook, set, otherSet)
	seed(&models.VariableSetWorkspace{VariableSetID: set.ID, WorkspaceID: otherWorkspace.ID},
		&models.VariableSetWorkspace{VariableSetID: otherSet.ID, WorkspaceID: otherWorkspace.ID})
	template := &models.AnsibleJobTemplate{ProjectID: project.ID, InventoryID: inventory.ID, PlaybookID: playbook.ID, Name: "template"}
	setVar := &models.VariableSetVariable{VariableSetID: set.ID, Key: "target", Description: "original"}
	otherSetVar := &models.VariableSetVariable{VariableSetID: set.ID, Key: "sibling", Description: "sibling"}
	wsVar := &models.Variable{WorkspaceID: workspace.ID, Key: "target", Description: "original"}
	otherWSVar := &models.Variable{WorkspaceID: workspace.ID, Key: "sibling", Description: "sibling"}
	seed(template, setVar, otherSetVar, wsVar, otherWSVar)
	templateVar := &models.AnsibleJobTemplateVariable{JobTemplateID: template.ID, Key: "target", Description: "original"}
	otherTemplateVar := &models.AnsibleJobTemplateVariable{JobTemplateID: template.ID, Key: "sibling", Description: "sibling"}
	seed(templateVar, otherTemplateVar)

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, token, err := keys.CreateUserToken(user.ID, "patch ID test", nil)
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	f := &writerFixture{db: db, token: token, router: buildHarnessRouter(t, db, authService, harnessIdentity{})}

	setPath := "/api/v2/varsets/" + set.ID
	orgPath := "/api/v2/organizations/" + org.Name
	orgSetPath := orgPath + "/varsets/" + set.ID
	wsPath := "/api/v2/workspaces/" + workspace.ID
	type patchAttribute struct {
		name, column string
		value        any
	}
	type patchCase struct {
		path, typ, table, rowID, urlID string
		attributes                     []patchAttribute
		sibling                        string
		detail                         string
	}
	const variableDetail = "data.id must match the variable ID in the URL"
	cases := []patchCase{
		{setPath, "varsets", "variable_sets", set.ID, set.ID, nil, otherSet.ID, variableDetail},
		{orgSetPath, "varsets", "variable_sets", set.ID, set.ID, nil, otherSet.ID, variableDetail},
		{setPath + "/relationships/vars/" + setVar.ID, "vars", "variable_set_variables", setVar.ID, setVar.ID, nil, otherSetVar.ID, variableDetail},
		{orgSetPath + "/relationships/vars/" + setVar.ID, "vars", "variable_set_variables", setVar.ID, setVar.ID, nil, otherSetVar.ID, variableDetail},
		{wsPath + "/vars/" + wsVar.ID, "vars", "variables", wsVar.ID, wsVar.ID, nil, otherWSVar.ID, variableDetail},
		{"/api/v2/ansible/job-templates/" + template.ID.String() + "/vars/" + templateVar.ID, "vars", "ansible_job_template_variables", templateVar.ID, templateVar.ID, nil, otherTemplateVar.ID, variableDetail},
	}
	add := func(path, typ, table string, id uuid.UUID, attributes []patchAttribute) {
		cases = append(cases, patchCase{
			path: "/api/v2/" + path + "/" + id.String(), typ: typ, table: table,
			rowID: id.String(), urlID: id.String(), attributes: attributes,
		})
	}

	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "platform"}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "pool"}
	tofu := &models.TofuVersion{Version: "0.0.0-" + suffix, Enabled: true}
	task := &models.RunTask{OrganizationID: org.ID, Name: "task", URL: "https://task.example.test"}
	sourceInventory := &models.AnsibleInventory{OrganizationID: org.ID, ProjectID: &project.ID, Name: "dynamic", Type: models.InventoryTypeDynamic}
	workflow := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: org.ID, ProjectID: project.ID, Name: "workflow"}
	connection := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "patch-" + suffix, OrganizationScoped: new(true)}
	seed(team, pool, tofu, task, sourceInventory, workflow, connection)
	runner := &models.Runner{OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "runner"}
	runImage := &models.RunImage{ID: uuid.New(), OrganizationID: org.ID, Name: "tofu", Kind: models.RunImageKindTofu, Image: "registry.test/tofu:1"}
	pull := &models.PullSecret{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "pull", SecretName: "pull", Registry: "registry.test", Reference: true}
	binding := &models.IdentityBinding{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "binding", Mechanism: "aws-irsa", ServiceAccount: "jobs", Annotations: models.JSONB{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/jobs"}}
	ssh := &models.GitCredential{OrganizationID: org.ID, Name: "ssh", Kind: models.GitCredentialKindSSHKey}
	gitCredential := &models.GitCredential{OrganizationID: org.ID, Name: "app", Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &connection.ID}
	notification := &models.NotificationConfiguration{WorkspaceID: &workspace.ID, Name: "notifications", Destination: models.NotificationDestinationGeneric, URL: "https://hooks.example.test/", Triggers: models.StringArray{"run:completed"}}
	attachment := &models.WorkspaceTask{WorkspaceID: workspace.ID, TaskID: task.ID, EnforcementLevel: "advisory"}
	projectAccess := &models.TeamProjectAccess{TeamID: team.ID, ProjectID: project.ID, Access: new("read")}
	workspaceAccess := &models.TeamWorkspaceAccess{TeamID: team.ID, WorkspaceID: workspace.ID, Access: new("read")}
	credentialType := &models.AnsibleCredentialType{ID: uuid.New(), OrganizationID: org.ID, Name: "monitoring", Inputs: []byte(`{}`), Injectors: []byte(`{}`)}
	credential := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "ssh", Type: models.CredentialTypeSSH}
	notificationTemplate := &models.AnsibleNotificationTemplate{OrganizationID: org.ID, Name: "webhook", Type: models.NotificationTypeWebhook, Config: []byte(`{"url":"https://hooks.example.test/"}`)}

	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: sourceInventory.ID, Name: "source", Type: models.InventorySourceTypeAWS}
	schedule := &models.AnsibleSchedule{OrganizationID: org.ID, JobTemplateID: &template.ID, Name: "schedule", Type: models.ScheduleTypeJobTemplate, CronExpression: "0 1 * * *", Timezone: "UTC"}
	module := &models.Module{ID: uuid.New(), OrganizationID: org.ID, Name: "module", Provider: "aws"}
	generic := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGit, AccountName: "relink-git"}
	seed(runner, runImage, pull, binding, ssh, gitCredential, notification, attachment, projectAccess, workspaceAccess,
		credentialType, credential, notificationTemplate, source, schedule, module, generic)
	node := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeInventorySync, InventorySourceID: &source.ID, Identifier: "sync"}
	seed(node)
	if _, err := repository.NewUserRepository(db).SetPlatformAdmin(user.ID, true, false); err != nil {
		t.Fatal(err)
	}

	_, adminToken, err := keys.CreateUserTokenWithScopes(user.ID, "patch ID admin", nil, []string{"platform:admin"})
	if err != nil {
		t.Fatal(err)
	}
	sessionService := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	rawSession, _, err := sessionService.Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "patch-" + suffix, Email: user.Email})
	if err != nil {
		t.Fatal(err)
	}
	f.session = &http.Cookie{Name: auth.SessionCookieName, Value: rawSession}

	aws := &models.AWSOIDCConfiguration{OrganizationID: org.ID, RoleARN: "arn:aws:iam::123456789012:role/before"}
	azure := &models.AzureOIDCConfiguration{OrganizationID: org.ID, ClientID: uuid.NewString(), SubscriptionID: uuid.NewString(), TenantID: uuid.NewString()}
	gcp := &models.GCPOIDCConfiguration{OrganizationID: org.ID, ServiceAccountEmail: "before@example.test", ProjectNumber: "1234", WorkloadProviderName: "projects/1234/locations/global/workloadIdentityPools/test/providers/test"}
	vault := &models.VaultOIDCConfiguration{OrganizationID: org.ID, Address: "https://vault.example.test", RoleName: "old"}
	run := &models.Run{WorkspaceID: workspace.ID, Operation: models.RunOperationPlanAndApply, Status: models.RunStatusPostPlanRunning, PlanOutput: models.PlanOutput{"resource_changes": []any{}}}
	seed(aws, azure, gcp, vault, run)
	stage := &models.TaskStage{RunID: run.ID, Stage: "post_plan", Status: "running"}
	seed(stage)
	result := &models.TaskResult{TaskStageID: stage.ID, TaskID: &task.ID, TaskName: task.Name, TaskURL: task.URL, Status: "running", EnforcementLevel: "mandatory"}
	seed(result)
	digest, err := runtask.PlanContentDigest(run)
	if err != nil {
		t.Fatal(err)
	}
	callbackToken := terraformHandlers.MintTaskPlanToken(terraformHandlers.TaskPlanTokenClaims{
		ResultID: result.ID, RunID: run.ID, StageID: stage.ID, WorkspaceID: workspace.ID,
		Purpose: models.TaskPlanStructure, PlanSHA256: digest,
	})

	add("ansible/credential-types", "ansible-credential-types", "ansible_credential_types", credentialType.ID, nil)
	add("ansible/credentials", "ansible-credentials", "ansible_credentials", credential.ID, nil)

	add("ansible/inventories", "ansible-inventories", "ansible_inventories", inventory.ID, nil)
	add("ansible/inventory-sources", "inventory-sources", "ansible_inventory_sources", source.ID, nil)
	add("ansible/job-templates", "ansible-job-templates", "ansible_job_templates", template.ID, nil)
	add("ansible/notification-templates", "ansible-notification-templates", "ansible_notification_templates", notificationTemplate.ID, nil)
	add("ansible/playbooks", "ansible-playbooks", "ansible_playbooks", playbook.ID, nil)
	add("ansible/schedules", "schedules", "ansible_schedules", schedule.ID, nil)
	add("ansible/workflow-nodes", "ansible-workflow-nodes", "ansible_workflow_nodes", node.ID, []patchAttribute{{"position-x", "position_x", 92}})
	add("ansible/workflows", "ansible-workflows", "ansible_workflows", workflow.ID, nil)
	add("agent-pools", "agent-pools", "agent_pools", pool.ID, []patchAttribute{{"name", "name", "new-pool"}})
	add("identity-bindings", "identity-bindings", "identity_bindings", binding.ID, []patchAttribute{{"per-job-sa", "per_job_sa", true}})
	add("pull-secrets", "pull-secrets", "pull_secrets", pull.ID, []patchAttribute{{"name", "name", "new-pull"}})
	add("run-images", "run-images", "run_images", runImage.ID, []patchAttribute{{"image", "image", "registry.test/tofu:2"}})
	add("runners", "runners", "runners", runner.ID, nil)
	add("vcs-connections", "vcs-connections", "vcs_connections", connection.ID, []patchAttribute{{"organization-scoped", "organization_scoped", false}})
	add("projects", "projects", "projects", project.ID, nil)
	add("teams", "teams", "teams", team.ID, nil)
	add("team-projects", "team-projects", "team_project_accesses", projectAccess.ID, []patchAttribute{{"access", "access", "write"}})
	add("team-workspaces", "team-workspaces", "team_workspace_accesses", workspaceAccess.ID, []patchAttribute{{"access", "access", "admin"}})

	cases = append(cases,
		patchCase{orgPath, "organizations", "organizations", org.ID.String(), org.Name, nil, "", ""},
		patchCase{"/api/v2/admin/organizations/" + org.Name, "organizations", "organizations", org.ID.String(), org.Name, []patchAttribute{{"registry-storage-limit", "registry_storage_limit", 107374182400}}, "", ""},
		patchCase{orgPath + "/projects/" + project.Name, "projects", "projects", project.ID.String(), project.Name, nil, "", ""},
		patchCase{orgPath + "/teams/" + team.Name, "teams", "teams", team.ID.String(), team.Name, nil, "", ""},
		patchCase{orgPath + "/workspaces/" + workspace.Name, "workspaces", "workspaces", workspace.ID, workspace.Name, nil, "", ""},
		patchCase{wsPath, "workspaces", "workspaces", workspace.ID, workspace.ID, nil, "", ""},
		patchCase{"/api/v2/ssh-keys/" + ssh.ID, "ssh-keys", "git_credentials", ssh.ID, ssh.ID, []patchAttribute{{"name", "name", "renamed"}}, "", ""},
		patchCase{wsPath + "/preparation", "workspace-preparation", "workspaces", workspace.ID, workspace.ID, []patchAttribute{{"command", "preparation_command", "make synth"}}, "", ""},
		patchCase{wsPath + "/relationships/ssh-key", "workspaces", "workspaces", workspace.ID, workspace.ID, []patchAttribute{{"id", "ssh_key_id", ssh.ID}}, "", ""},
		patchCase{"/api/v2/git-credentials/" + gitCredential.ID, "git-credentials", "git_credentials", gitCredential.ID, gitCredential.ID, []patchAttribute{{"path-prefix", "path_prefix", "platform/modules"}}, "", ""},
		patchCase{"/api/v2/admin/terraform-versions/" + tofu.ID, "terraform-versions", "tofu_versions", tofu.ID, tofu.ID, []patchAttribute{{"enabled", "enabled", false}}, "", ""},
		patchCase{"/api/v2/notification-configurations/" + notification.ID, "notification-configurations", "notification_configurations", notification.ID, notification.ID, []patchAttribute{{"name", "name", "renamed"}}, "", ""},
		patchCase{"/api/v2/tasks/" + task.ID, "tasks", "run_tasks", task.ID, task.ID, nil, "", ""},
		patchCase{"/api/v2/tasks/" + task.ID + "/plan-data", "task-plan-data", "run_tasks", task.ID, task.ID, []patchAttribute{{"plan-data", "plan_data", "full"}}, "", ""},
		patchCase{wsPath + "/tasks/" + attachment.ID, "workspace-tasks", "workspace_tasks", attachment.ID, attachment.ID, []patchAttribute{{"enforcement-level", "enforcement_level", "mandatory"}}, "", ""},
		patchCase{"/api/v2/projects/" + project.ID.String() + "/relationships/team-access/" + projectAccess.ID.String(), "team-projects", "team_project_accesses", projectAccess.ID.String(), projectAccess.ID.String(), []patchAttribute{{"access", "access", "write"}}, "", ""},
		patchCase{wsPath + "/relationships/team-access/" + workspaceAccess.ID.String(), "team-workspaces", "team_workspace_accesses", workspaceAccess.ID.String(), workspaceAccess.ID.String(), []patchAttribute{{"access", "access", "admin"}}, "", ""},
		patchCase{orgPath + "/registry/modules/module/aws", "registry-modules", "modules", module.ID.String(), module.ID.String(), []patchAttribute{{"vcs_connection_id", "vcs_connection_id", generic.ID.String()}, {"vcs_repository", "vcs_repository", "infra/module"}}, "", ""},
	)
	cases = append(cases,
		patchCase{"/api/v2/oidc-configurations/" + aws.ID, "aws-oidc-configurations", schema.NamingStrategy{}.TableName("AWSOIDCConfiguration"), aws.ID, aws.ID, []patchAttribute{{"role-arn", "role_arn", "arn:aws:iam::123456789012:role/after"}}, "", ""},
		patchCase{"/api/v2/oidc-configurations/" + azure.ID, "azure-oidc-configurations", schema.NamingStrategy{}.TableName("AzureOIDCConfiguration"), azure.ID, azure.ID, []patchAttribute{{"client-id", "client_id", uuid.NewString()}}, "", ""},
		patchCase{"/api/v2/oidc-configurations/" + gcp.ID, "gcp-oidc-configurations", schema.NamingStrategy{}.TableName("GCPOIDCConfiguration"), gcp.ID, gcp.ID, []patchAttribute{{"service-account-email", "service_account_email", "after@example.test"}}, "", ""},
		patchCase{"/api/v2/oidc-configurations/" + vault.ID, "vault-oidc-configurations", schema.NamingStrategy{}.TableName("VaultOIDCConfiguration"), vault.ID, vault.ID, []patchAttribute{{"role", "role_name", "new"}}, "", ""},
		patchCase{"/api/v2/task-results/" + result.ID + "/callback", "task-results", "task_results", result.ID, result.ID, []patchAttribute{{"status", "status", "passed"}, {"message", "message", "done"}}, "", ""},
		patchCase{"/api/v2/organization-memberships/" + member.ID.String(), "organization-memberships", "organization_members", member.ID.String(), member.ID.String(), []patchAttribute{}, "", "ID in request body does not match URL parameter"},
	)
	// Host and group writes start their own transaction, so use committed rows for those two.
	members, host, group := patchInventoryMembers(t, poolDB, suffix)
	add("ansible/groups", "ansible-groups", "ansible_inventory_groups", group.ID, nil)
	add("ansible/hosts", "ansible-hosts", "ansible_inventory_hosts", host.ID, nil)

	remote := &models.VCSConnectionGitRemote{
		VCSConnectionID: generic.ID, OrganizationID: org.ID, URL: "ssh://git@git.example.test",
		AuthMethod: models.GitAuthSSHKey, PendingPublicKey: "pending-key",
	}
	gpg := &models.GPGKey{OrganizationID: org.ID, KeyID: "1234567890ABCDEF", CreatedBy: user.ID}
	change := &models.ChangeRequest{WorkspaceID: workspace.ID, Subject: "review", CreatedBy: user.ID}
	seed(remote, gpg, change)
	cases = append(cases, patchCase{
		"/api/v2/vcs-connections/" + generic.ID.String(), "vcs-connections", remote.TableName(),
		generic.ID.String(), generic.ID.String(),
		[]patchAttribute{{"pending-key", "pending_public_key", nil}},
		"", "",
	})

	registered := make(map[string]bool)
	for _, entry := range f.router.Routes() {
		if entry.Method == http.MethodPatch {
			registered[entry.Path] = false
		}
	}
	covered := func(path string) string {
		t.Helper()
		actual := strings.Split(path, "/")
		for pattern := range registered {
			parts := strings.Split(pattern, "/")
			if len(parts) != len(actual) {
				continue
			}
			match := true
			for i, part := range parts {
				if !strings.HasPrefix(part, ":") && part != actual[i] {
					match = false
					break
				}
			}
			if match {
				registered[pattern] = true
				return pattern
			}
		}
		t.Fatalf("no registered PATCH route matches %s", path)
		return ""
	}

	// The project and workspace updates replace the tag bindings, which are rows of their own.
	// The named workspace route is not listed: it stores no tag bindings.
	projectTag := &models.TagBinding{Key: "team", Value: "original", ProjectID: &project.ID}
	workspaceTag := &models.TagBinding{Key: "team", Value: "original", WorkspaceID: &workspace.ID}
	seed(projectTag, workspaceTag)
	tagOwners := map[string]string{
		"/api/v2/projects/" + project.ID.String(): "project_id",
		orgPath + "/projects/" + project.Name:     "project_id",
		wsPath:                                    "workspace_id",
	}
	namedRoutes := map[string]bool{
		orgPath + "/projects/" + project.Name:     true,
		orgPath + "/teams/" + team.Name:           true,
		orgPath + "/workspaces/" + workspace.Name: true,
	}
	t.Run("numeric ID on non-PATCH writes", func(t *testing.T) {
		keyName := "create-numeric-id"
		body, err := json.Marshal(map[string]any{"data": map[string]any{
			"type": "ssh-keys", "id": 123, "attributes": map[string]any{"name": keyName, "value": gitCredentialPrivateKey(t)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		rec := f.send(t, http.MethodPost, orgPath+"/ssh-keys", string(body))
		if rec.Code != http.StatusCreated {
			t.Errorf("SSH key POST status = %d, want 201", rec.Code)
		} else {
			var created models.GitCredential
			if err := db.First(&created, "organization_id = ? AND name = ? AND kind = ?", org.ID, keyName, models.GitCredentialKindSSHKey).Error; err != nil {
				t.Errorf("reading created SSH key: %v", err)
			}
		}

		planTask := &models.RunTask{OrganizationID: org.ID, Name: "plan-task", URL: task.URL, Enabled: true, PlanData: models.TaskPlanFull}
		seed(planTask)
		seed(&models.WorkspaceTask{WorkspaceID: workspace.ID, TaskID: planTask.ID, EnforcementLevel: "advisory"})
		rec = f.send(t, http.MethodPut, wsPath+"/run-tasks/"+planTask.ID+"/plan-access",
			`{"data":{"type":"workspace-task-plan-access","id":123,"attributes":{"full-plan-access":true}}}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"full-plan-access":true`) {
			t.Errorf("task plan access PUT status = %d, want 200 with full plan access: %s", rec.Code, rec.Body)
		}
	})

	for _, route := range cases {
		t.Run(covered(route.path)+"/"+route.typ, func(t *testing.T) {
			requestDB, caller := db, f
			switch {
			case route.typ == "ansible-hosts" || route.typ == "ansible-groups":
				requestDB, caller = poolDB, members
			case strings.HasPrefix(route.path, "/api/v2/admin/"):
				admin := *f
				admin.token = adminToken
				caller = &admin
			case route.typ == "task-results":
				integration := *f
				integration.token = callbackToken
				caller = &integration
			}
			readRow := func(t *testing.T, id string) (row string) {
				t.Helper()
				column := "id"
				if route.table == remote.TableName() {
					column = "vcs_connection_id"
				}
				if err := requestDB.Raw("SELECT to_jsonb(row)::text FROM "+route.table+" AS row WHERE "+column+" = ?", id).Row().Scan(&row); err != nil {
					t.Fatalf("reading stored resource: %v", err)
				}
				return row
			}
			conflictID := route.sibling
			if conflictID == "" {
				conflictID = "another-resource"
				if _, err := uuid.Parse(route.urlID); err == nil {
					conflictID = uuid.NewString()
				}
			}
			detail := route.detail
			if detail == "" {
				detail = "data.id must match the resource ID in the URL"
			}
			type patchVariant struct {
				name, id, path string
				want           int
			}
			variants := []patchVariant{
				{"conflicting", conflictID, route.path, http.StatusBadRequest},
				{"omitted", "", route.path, http.StatusOK},
				{"matching", route.urlID, route.path, http.StatusOK},
			}
			if namedRoutes[route.path] {
				rec := caller.send(t, http.MethodGet, route.path, "")
				var doc struct {
					Data jsonapi.ResourceID
				}
				if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil || doc.Data.ID != route.rowID {
					t.Fatalf("GET named resource: %d %s", rec.Code, rec.Body)
				}
				variants = variants[1:]
				variants[1].id = doc.Data.ID
				variants[1].name = "ID from GET"
			}
			pathID := route.path[strings.LastIndexByte(route.path, '/')+1:]
			if parsed, err := uuid.Parse(pathID); err == nil && parsed.String() == route.urlID {
				upperPath := strings.TrimSuffix(route.path, pathID) + strings.ToUpper(pathID)
				bodyID := route.urlID
				if route.typ == "team-projects" || route.typ == "team-workspaces" || route.typ == "organization-memberships" {
					rec := caller.send(t, http.MethodGet, upperPath, "")
					var doc struct {
						Data jsonapi.ResourceID
					}
					if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil || doc.Data.ID != route.rowID {
						t.Fatalf("GET resource at uppercase URL: %d %s", rec.Code, rec.Body)
					}
					bodyID = doc.Data.ID
				}
				variants = append(variants, patchVariant{"matching at uppercase URL", bodyID, upperPath, http.StatusOK})
			}
			if _, err := uuid.Parse(route.urlID); err == nil {
				variants = append(variants, patchVariant{"matching in uppercase", strings.ToUpper(route.urlID), route.path, http.StatusOK})
			}
			tagOwner := tagOwners[route.path]
			for _, variant := range variants {
				t.Run(variant.name, func(t *testing.T) {
					if requestDB == db {
						if err := db.SavePoint("patch_id_case").Error; err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := db.RollbackTo("patch_id_case").Error; err != nil {
								t.Error(err)
							}
						})
					}
					before := readRow(t, route.rowID)
					var siblingBefore string
					if route.sibling != "" {
						siblingBefore = readRow(t, route.sibling)
					}
					edits := route.attributes
					if edits == nil {
						edits = []patchAttribute{{"description", "description", "edited description " + variant.name}}
					}
					attrs := make(map[string]any, len(edits))
					for _, edit := range edits {
						attrs[edit.name] = edit.value
					}
					data := map[string]any{"type": route.typ, "attributes": attrs}
					if route.typ == "varsets" {
						data["relationships"] = map[string]any{
							"workspaces": map[string]any{"data": []jsonapi.ResourceID{{Type: "workspaces", ID: workspace.ID}}},
						}
					}
					if tagOwner != "" {
						data["relationships"] = map[string]any{
							"tag-bindings": map[string]any{"data": []any{map[string]any{
								"type": "tag-bindings", "attributes": map[string]any{"key": "owner", "value": "platform"},
							}}},
						}
					}
					if variant.id != "" {
						data["id"] = variant.id
					}
					body, err := json.Marshal(map[string]any{"data": data})
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, variant.path, strings.NewReader(string(body)))
					req.Header.Set("Content-Type", "application/vnd.api+json")
					req.Header.Set("Authorization", "Bearer "+caller.token)
					rec := httptest.NewRecorder()
					caller.router.ServeHTTP(rec, req)
					if route.typ == "organization-memberships" && variant.name == "omitted" {
						if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "required") || readRow(t, route.rowID) != before {
							t.Errorf("omitted membership ID: %d %s", rec.Code, rec.Body)
						}
						return
					}
					if rec.Code != variant.want {
						t.Errorf("status = %d, want %d: %s", rec.Code, variant.want, rec.Body)
					}
					after := readRow(t, route.rowID)
					if variant.want == http.StatusBadRequest {
						var doc jsonapi.ErrorDocument
						if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || len(doc.Errors) != 1 ||
							doc.Errors[0].Detail == nil || *doc.Errors[0].Detail != detail {
							t.Errorf("want %q, got %s", detail, rec.Body)
						}
						if after != before {
							t.Error("conflicting PATCH changed the target row")
						}
					} else if route.typ == "organization-memberships" {
						if after != before {
							t.Error("membership PATCH changed the stored resource")
						}
					} else {
						var stored map[string]any
						if err := json.Unmarshal([]byte(after), &stored); err != nil {
							t.Fatal(err)
						}
						for _, edit := range edits {
							wantJSON, err := json.Marshal(edit.value)
							if err != nil {
								t.Fatal(err)
							}
							var want any
							if err := json.Unmarshal(wantJSON, &want); err != nil {
								t.Fatal(err)
							}
							if edit.name == "pending-key" {
								want = ""
							}
							got, present := stored[edit.column]
							if !present || !reflect.DeepEqual(got, want) {
								t.Errorf("stored %s = %v (present %t), want %v", edit.column, got, present, want)
							}
						}
					}
					if route.typ == "varsets" {
						want := workspace.ID
						if variant.want == http.StatusBadRequest {
							want = otherWorkspace.ID
						}
						for setID, workspaceID := range map[string]string{route.rowID: want, route.sibling: otherWorkspace.ID} {
							var attached []string
							if err := db.Model(&models.VariableSetWorkspace{}).Where("variable_set_id = ?", setID).Pluck("workspace_id", &attached).Error; err != nil {
								t.Fatalf("reading workspace attachments: %v", err)
							}
							if !slices.Equal(attached, []string{workspaceID}) {
								t.Errorf("set %s workspace attachments = %v, want [%s]", setID, attached, workspaceID)
							}
						}
					}
					if tagOwner != "" {
						want := []string{"owner=platform"}
						if variant.want == http.StatusBadRequest {
							want = []string{"team=original"}
						}
						var tags []string
						if err := db.Model(&models.TagBinding{}).Where(tagOwner+" = ?", route.rowID).Pluck("key || '=' || value", &tags).Error; err != nil {
							t.Fatalf("reading tag bindings: %v", err)
						}
						if !slices.Equal(tags, want) {
							t.Errorf("stored tag bindings = %v, want %v", tags, want)
						}
					}
					if route.sibling != "" && readRow(t, route.sibling) != siblingBefore {
						t.Error("PATCH changed the sibling row")
					}
				})
			}
		})
	}
	// These contracts have no primary resource ID to match against the route parameter.
	seed(&models.AccountWelcome{UserID: user.ID, Variant: "combined"})
	tagBody := `{"data":[{"type":"tag-bindings","id":"tag-binding-id","attributes":{"key":"owner","value":"platform"}}]}`
	for _, route := range []struct {
		path, body, response string
		session              bool
	}{
		{"/api/v2/projects/" + project.ID.String() + "/tag-bindings", tagBody, `"value":"platform"`, false},
		{wsPath + "/tag-bindings", tagBody, `"value":"platform"`, false},
		{"/api/v2/workspaces/change-requests/" + change.ID, "", `"archived-by":"` + user.ID.String() + `"`, false},
		{"/api/registry/private/v2/gpg-keys/" + org.Name + "/" + gpg.KeyID, `{"data":{"type":"gpg-keys","id":"gpg-keys","attributes":{"namespace":"` + org.Name + `"}}}`, gpg.KeyID, false},
		{"/api/v2/account/update", `{"data":{"type":"users","id":"other-user","attributes":{"bio":"edited bio"}}}`, `"bio":"edited bio"`, true},
		{"/api/v2/account/welcome", `{"data":{"type":"account-welcomes","id":"other-user","attributes":{"tools":["ansible"]}}}`, `"tools":["ansible"]`, true},
	} {
		t.Run(covered(route.path), func(t *testing.T) {
			send := f.send
			if route.session {
				send = f.sendSession
			}
			rec := send(t, http.MethodPatch, route.path, route.body)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), route.response) {
				t.Errorf("status = %d, want 200 with %q: %s", rec.Code, route.response, rec.Body)
			}
		})
	}
	projectTagsPath := "/api/v2/projects/" + project.ID.String() + "/relationships/tag-bindings"
	t.Run(covered(projectTagsPath), func(t *testing.T) {
		body := strings.Replace(tagBody, "platform", "relationship", 1)
		rec := f.send(t, http.MethodPatch, projectTagsPath, body)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body)
		}
		var tags []string
		if err := db.Model(&models.TagBinding{}).Where("project_id = ?", project.ID).Pluck("key || '=' || value", &tags).Error; err != nil {
			t.Fatalf("reading project tag bindings: %v", err)
		}
		if !slices.Equal(tags, []string{"owner=relationship"}) {
			t.Errorf("stored project tag bindings = %v, want [owner=relationship]", tags)
		}
	})
	// The separate sign-in proxy speaks Zitadel's session checks document, outside the JSON:API surface.
	if _, ok := registered["/auth/sessions/:id"]; ok {
		registered["/auth/sessions/:id"] = true
	}
	for route, tested := range registered {
		if !tested {
			t.Errorf("unclassified PATCH route %s", route)
		}
	}
}

func patchInventoryMembers(t *testing.T, db *gorm.DB, suffix string) (*writerFixture, *models.AnsibleInventoryHost, *models.AnsibleInventoryGroup) {
	t.Helper()
	user := &models.User{ID: uuid.New(), ZitadelSubject: "patch-inventory-" + suffix, Email: "patch-inventory-" + suffix + "@test.local"}
	org := &models.Organization{ID: uuid.New(), Name: "patch-inventory-" + suffix}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	member := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: user.ID}
	teamMember := &models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: user.ID}
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, Name: "inventory"}
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: inventory.ID, Name: "host", Hostname: "host.example.test"}
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: inventory.ID, Name: "group"}
	for _, row := range []any{user, org, owners, member, teamMember, inventory, host, group} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
		t.Cleanup(func() {
			if err := db.Unscoped().Delete(row).Error; err != nil {
				t.Errorf("removing %T: %v", row, err)
			}
		})
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db),
		repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	key, token, err := keys.CreateUserToken(user.ID, "patch inventory member ID", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Unscoped().Delete(key).Error; err != nil {
			t.Errorf("removing test API key: %v", err)
		}
	})
	service := auth.NewService(repository.NewUserRepository(db))
	service.SetAPIKeyService(keys)
	return &writerFixture{db: db, token: token, router: buildHarnessRouter(t, db, service, harnessIdentity{})}, host, group
}
