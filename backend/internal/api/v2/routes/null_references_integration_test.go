// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// refusal is how an update refuses one JSON value of a member that names another object (#1660), with
// the reference kept. The zero value means the value is not refused: the update answers 200 and the
// reference is empty afterwards.
type refusal struct {
	status int
	detail string // part of the answer's detail
}

// nullOf is the refusal of a null by jsonapi.WriteNullRefused, which names the member by its path.
func nullOf(path string) refusal {
	return refusal{http.StatusBadRequest, path + " cannot be null: "}
}

// sqlNull is what stored reports for a column without a value, apart from an empty string.
const sqlNull = "NULL"

// referenceMember is one member of an update request that names another object.
type referenceMember struct {
	route string // for the test's name
	path  string
	typ   string // data.type
	attr  string // the attribute, or
	rel   string // the relationship, sent as {"data": ...}
	also  string // attributes sent beside it, as JSON members

	// table, column and id are where the reference is stored, value what it holds before each request.
	table, column string
	id            any
	value         any
	// count reads the reference instead, for one stored as rows of a join table, and rows puts back
	// the one row it holds before each request, with the row's id.
	count, rows string
	setup       string // run before each request, with the row's id

	null, empty refusal
}

func (m referenceMember) name() string {
	member := m.attr
	if m.rel != "" {
		member = m.rel + " (relationship)"
	}
	return m.route + " " + member
}

// body is the update with the member holding value, or without the member when value is "".
func (m referenceMember) body(value string) string {
	attributes, relationships := m.also, ""
	if value != "" && m.attr != "" {
		if attributes != "" {
			attributes += ","
		}
		attributes += fmt.Sprintf("%q:%s", m.attr, value)
	}
	if value != "" && m.rel != "" {
		relationships = fmt.Sprintf(`,"relationships":{%q:{"data":%s}}`, m.rel, value)
	}
	return fmt.Sprintf(`{"data":{"type":%q,"attributes":{%s}%s}}`, m.typ, attributes, relationships)
}

func (m referenceMember) emptyValue() string {
	switch {
	case m.count != "":
		return "[]"
	case m.rel != "":
		return `{"id":"","type":"` + m.rel + `s"}`
	default:
		return `""`
	}
}

type nullReferences struct {
	*writerFixture
	org  string
	pool uuid.UUID
	// outsider is the token of a member of the organization whose team grants nothing.
	outsider string
	members  []referenceMember
}

func newNullReferences(t *testing.T) *nullReferences {
	t.Helper()
	f := &nullReferences{writerFixture: newWriterFixture(t)}
	sfx := uuid.NewString()[:8]
	create := func(rows ...any) {
		t.Helper()
		for _, row := range rows {
			if err := f.db.Create(row).Error; err != nil {
				t.Fatalf("seeding %T: %v", row, err)
			}
		}
	}

	org := &models.Organization{ID: uuid.New(), Name: "nullref-" + sfx, Email: "nullref-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	team := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "platform"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "nullref-project"}
	admin := "admin"
	create(org, owners, team, project,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: f.user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: f.user.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: owners.ID, ProjectID: project.ID, Access: &admin})
	// The repository makes an organization's first project its default; these rows are inserted directly.
	if err := f.db.Model(org).UpdateColumn("default_project_id", project.ID).Error; err != nil {
		t.Fatalf("making the project the default: %v", err)
	}

	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "pool", OrganizationScoped: true}
	binding := &models.IdentityBinding{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "binding", Mechanism: "aws-irsa", ServiceAccount: "jobs"}
	tofu := &models.RunImage{ID: uuid.New(), OrganizationID: org.ID, Name: "tofu", Kind: models.RunImageKindTofu, Image: "registry.test/tofu:1"}
	ans := &models.RunImage{ID: uuid.New(), OrganizationID: org.ID, Name: "ansible", Kind: models.RunImageKindAnsible, Image: "registry.test/ansible:1"}
	registry := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "registry", Type: models.CredentialTypeRegistry}
	aws := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "aws", Type: models.CredentialTypeAWSAccessKey}
	ssh := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "ssh", Type: models.CredentialTypeSSH}
	pull := &models.PullSecret{ID: uuid.New(), OrganizationID: org.ID, AgentPoolID: pool.ID, Name: "pull", SecretName: "pull", Registry: "registry.test"}
	connection := &models.VCSConnection{ID: uuid.New(), OrganizationID: org.ID, Provider: models.VCSProviderGitHub, AccountName: "acme", AccountType: "organization", InstallationID: "1"}
	customType := &models.AnsibleCredentialType{ID: uuid.New(), OrganizationID: org.ID, Name: "monitoring", Inputs: []byte(`{}`), Injectors: []byte(`{}`)}
	custom := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org.ID, Name: "custom", Type: models.CredentialTypeCustom, CredentialTypeID: &customType.ID}
	create(customType, custom)
	create(pool, binding, tofu, ans, registry, aws, ssh, pull, connection)

	workspace := &models.Workspace{ID: "ws-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], ProjectID: project.ID, Name: "nullref-workspace", ExecutionMode: "remote"}
	sshKey := &models.GitCredential{ID: "sshkey-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], OrganizationID: org.ID, Name: "key", Kind: models.GitCredentialKindSSHKey}
	gitApp := &models.GitCredential{ID: "gitcred-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], OrganizationID: org.ID, Name: "app", Kind: models.GitCredentialKindGitHubApp, Host: "github.com", VCSConnectionID: &connection.ID}
	varset := &models.VariableSet{ID: "varset-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16], OrganizationID: org.ID, Name: "set"}
	create(workspace, sshKey, gitApp, varset)

	static := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "static", Type: models.InventoryTypeStatic}
	dynamic := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "dynamic", Type: models.InventoryTypeDynamic}
	vcsInventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "vcs", Type: models.InventoryTypeVCS, VCSRepository: "acme/hosts", InventoryPath: "hosts"}
	constructed := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org.ID, ProjectID: &project.ID, Name: "constructed", Type: models.InventoryTypeConstructed}
	create(static, dynamic, vcsInventory, constructed, &models.AnsibleConstructedInput{ConstructedID: constructed.ID, InputID: static.ID})
	parent := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: static.ID, Name: "parent"}
	child := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: static.ID, Name: "child"}
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: dynamic.ID, Name: "source", Type: models.InventorySourceTypeAWS}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "playbook", PlaybookPath: "site.yml", SourceMode: "cached"}
	create(parent, child, source, playbook)
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project.ID, PlaybookID: playbook.ID, InventoryID: static.ID, Name: "template"}
	workflow := &models.AnsibleWorkflow{ID: uuid.New(), OrganizationID: org.ID, ProjectID: project.ID, Name: "workflow"}
	create(template, workflow)
	node := &models.AnsibleWorkflowNode{ID: uuid.New(), WorkflowID: workflow.ID, NodeType: models.WorkflowNodeTypeInventorySync, InventorySourceID: &source.ID, Identifier: "sync"}
	create(node)
	if err := f.db.Model(template).Association("Credentials").Append(ssh); err != nil {
		t.Fatalf("attaching the template's credential: %v", err)
	}
	if err := f.db.Model(varset).Association("Workspaces").Append(workspace); err != nil {
		t.Fatalf("attaching the set's workspace: %v", err)
	}
	if err := f.db.Model(varset).Association("Projects").Append(project); err != nil {
		t.Fatalf("attaching the set's project: %v", err)
	}
	f.org, f.pool = org.Name, pool.ID

	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "outsider-" + sfx, Email: "outsider-" + sfx + "@test.local"}
	create(outsider,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: outsider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: outsider.ID})
	_, token, err := f.keys.CreateUserToken(outsider.ID, "outsider token", nil)
	if err != nil {
		t.Fatal(err)
	}
	f.outsider = token

	at := func(format string, id any) string { return fmt.Sprintf("/api/v2/"+format, id) }
	add := func(m referenceMember) { f.members = append(f.members, m) }

	// Both project routes and both workspace routes share a request type and not a handler.
	for route, path := range map[string]string{
		"project by id":   at("projects/%s", project.ID),
		"project by name": "/api/v2/organizations/" + org.Name + "/projects/" + project.Name,
	} {
		m := referenceMember{route: route, path: path, typ: "projects", table: "projects", id: project.ID}
		for attr, value := range map[string]uuid.UUID{
			"default-agent-pool-id": pool.ID, "tofu-run-image-id": tofu.ID, "ansible-run-image-id": ans.ID, "identity-binding-id": binding.ID,
		} {
			m.attr, m.column, m.value = attr, strings.ReplaceAll(attr, "-", "_"), value
			add(m)
		}
	}
	for route, path := range map[string]string{
		"workspace by id":   at("workspaces/%s", workspace.ID),
		"workspace by name": "/api/v2/organizations/" + org.Name + "/workspaces/" + workspace.Name,
	} {
		m := referenceMember{route: route, path: path, typ: "workspaces", table: "workspaces", id: workspace.ID}
		for attr, value := range map[string]uuid.UUID{"run-image-id": tofu.ID, "identity-binding-id": binding.ID} {
			m.attr, m.column, m.value = attr, strings.ReplaceAll(attr, "-", "_"), value
			add(m)
		}
		m.attr, m.column, m.value = "agent-pool-id", "agent_pool_id", pool.ID
		m.setup = "UPDATE workspaces SET execution_mode = 'agent', execution_overwritten = true WHERE id = ?"
		add(m)
		m.attr, m.column, m.value, m.setup = "vcs-connection-id", "vcs_connection_id", connection.ID, ""
		m.null, m.empty = refusal{}, refusal{http.StatusBadRequest, "invalid UUID length: 0"}
		add(m)
	}
	add(referenceMember{
		route: "workspace ssh-key", path: at("workspaces/%s/relationships/ssh-key", workspace.ID), typ: "workspaces", attr: "id",
		table: "workspaces", column: "ssh_key_id", id: workspace.ID, value: sshKey.ID,
		empty: refusal{http.StatusUnprocessableEntity, "data.attributes.id: must be an SSH key ID or null"},
	})

	orgPath := "/api/v2/organizations/" + org.Name
	for attr, value := range map[string]uuid.UUID{"tofu-run-image-id": tofu.ID, "ansible-run-image-id": ans.ID, "identity-binding-id": binding.ID} {
		add(referenceMember{
			route: "organization", path: orgPath, typ: "organizations", attr: attr,
			table: "organizations", column: strings.ReplaceAll(attr, "-", "_"), id: org.ID, value: value,
		})
	}
	add(referenceMember{
		route: "organization", path: orgPath, typ: "organizations", rel: "default-agent-pool",
		table: "organizations", column: "default_agent_pool_id", id: org.ID, value: pool.ID,
	})

	for route, path := range map[string]string{
		"team by id":   at("teams/%s", team.ID),
		"team by name": orgPath + "/teams/" + team.Name,
	} {
		add(referenceMember{
			route: route, path: path, typ: "teams", attr: "sso-team-id",
			table: "teams", column: "sso_team_id", id: team.ID, value: "group-" + sfx,
		})
	}

	tm := referenceMember{route: "job template", path: at("ansible/job-templates/%s", template.ID), typ: "ansible-job-templates", table: "ansible_job_templates", id: template.ID}
	for _, m := range []referenceMember{
		{attr: "run-image-id", column: "run_image_id", value: ans.ID},
		{attr: "identity-binding-id", column: "identity_binding_id", value: binding.ID},
		{rel: "agent-pool", column: "agent_pool_id", value: pool.ID},
		{rel: "playbook", column: "playbook_id", value: playbook.ID, null: nullOf("data.relationships.playbook.data"), empty: refusal{http.StatusBadRequest, "Invalid playbook ID"}},
		{rel: "inventory", column: "inventory_id", value: static.ID, null: nullOf("data.relationships.inventory.data"), empty: refusal{http.StatusBadRequest, "Invalid inventory ID"}},
	} {
		m.route, m.path, m.typ, m.table, m.id = tm.route, tm.path, tm.typ, tm.table, tm.id
		add(m)
	}
	add(referenceMember{
		route: tm.route, path: tm.path, typ: tm.typ, rel: "credentials", null: nullOf("data.relationships.credentials.data"),
		count: "SELECT count(*) FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", id: template.ID,
		rows: "INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, '" + ssh.ID.String() + "') ON CONFLICT DO NOTHING",
	})

	for attr, value := range map[string]uuid.UUID{"credential-id": aws.ID, "run-image-id": ans.ID, "identity-binding-id": binding.ID} {
		add(referenceMember{
			route: "inventory source", path: at("ansible/inventory-sources/%s", source.ID), typ: "inventory-sources", attr: attr,
			table: "ansible_inventory_sources", column: strings.ReplaceAll(attr, "-", "_"), id: source.ID, value: value,
		})
	}

	inventory := func(inv *models.AnsibleInventory) referenceMember {
		return referenceMember{route: inv.Name + " inventory", path: at("ansible/inventories/%s", inv.ID), typ: "ansible-inventories", table: "ansible_inventories", id: inv.ID}
	}
	m := inventory(vcsInventory)
	m.attr, m.column, m.value = "identity-binding-id", "identity_binding_id", binding.ID
	add(m)
	m.attr, m.rel, m.column, m.value, m.null, m.empty = "", "vcs-connection", "vcs_connection_id", connection.ID, nullOf("data.relationships.vcs-connection.data"), nullOf("data.relationships.vcs-connection.data")
	add(m)
	m = inventory(static)
	m.rel, m.column, m.value = "vcs-connection", "vcs_connection_id", connection.ID
	add(m)
	m.rel, m.column, m.value, m.null = "project", "project_id", project.ID, nullOf("data.relationships.project.data")
	m.empty = refusal{http.StatusUnprocessableEntity, "The project of an inventory cannot be changed"}
	add(m)
	m = inventory(dynamic)
	m.rel, m.column, m.value = "vcs-connection", "vcs_connection_id", connection.ID
	add(m)
	m = inventory(constructed)
	m.attr, m.null, m.empty = "input-inventory-ids", nullOf("data.attributes.input-inventory-ids"), refusal{http.StatusBadRequest, "at least one input inventory"}
	m.count = "SELECT count(*) FROM ansible_constructed_inputs WHERE constructed_id = ?"
	m.rows = "INSERT INTO ansible_constructed_inputs (constructed_id, input_id) VALUES (?, '" + static.ID.String() + "') ON CONFLICT DO NOTHING"
	add(m)

	add(referenceMember{
		route: "playbook", path: at("ansible/playbooks/%s", playbook.ID), typ: "ansible-playbooks", rel: "vcs-connection",
		table: "ansible_playbooks", column: "vcs_connection_id", id: playbook.ID, value: connection.ID,
	})
	add(referenceMember{
		route: "group", path: at("ansible/groups/%s", child.ID), typ: "ansible-groups", rel: "parent",
		table: "ansible_inventory_groups", column: "parent_id", id: child.ID, value: parent.ID,
	})
	add(referenceMember{
		route: "ansible credential", path: at("ansible/credentials/%s", ssh.ID), typ: "ansible-credentials", rel: "project",
		table: "ansible_credentials", column: "project_id", id: ssh.ID, value: project.ID,
		empty: refusal{http.StatusBadRequest, "Invalid project ID"},
	})
	add(referenceMember{
		route: "custom credential", path: at("ansible/credentials/%s", custom.ID), typ: "ansible-credentials", rel: "credential-type",
		table: "ansible_credentials", column: "credential_type_id", id: custom.ID, value: customType.ID,
		null: nullOf("data.relationships.credential-type.data"), empty: nullOf("data.relationships.credential-type.data"),
	})
	add(referenceMember{
		route: "workflow node", path: at("ansible/workflow-nodes/%s", node.ID), typ: "ansible-workflow-nodes", rel: "inventory-source",
		table: "ansible_workflow_nodes", column: "inventory_source_id", id: node.ID, value: source.ID,
		null: refusal{http.StatusBadRequest, "inventory-source"}, empty: refusal{http.StatusBadRequest, "Invalid inventory source ID"},
	})
	add(referenceMember{
		route: "run image", path: at("run-images/%s", tofu.ID), typ: "run-images", attr: "registry-credential-id",
		table: "run_images", column: "registry_credential_id", id: tofu.ID, value: registry.ID,
	})
	add(referenceMember{
		route: "pull secret", path: at("pull-secrets/%s", pull.ID), typ: "pull-secrets", attr: "registry-credential-id", also: `"reference":true`,
		table: "pull_secrets", column: "registry_credential_id", id: pull.ID, value: registry.ID,
	})
	add(referenceMember{
		route: "git credential", path: at("git-credentials/%s", gitApp.ID), typ: "git-credentials", rel: "vcs-connection",
		table: "git_credentials", column: "vcs_connection_id", id: gitApp.ID, value: connection.ID,
		null: refusal{http.StatusUnprocessableEntity, "vcs-connection"}, empty: refusal{http.StatusUnprocessableEntity, "vcs-connection"},
	})
	for route, path := range map[string]string{
		"variable set by id": at("varsets/%s", varset.ID), "variable set of an organization": orgPath + "/varsets/" + varset.ID,
	} {
		m := referenceMember{route: route, path: path, typ: "varsets", id: varset.ID}
		for _, list := range []struct{ rel, table, column, holds string }{
			{"workspaces", "variable_set_workspaces", "workspace_id", workspace.ID},
			{"projects", "variable_set_projects", "project_id", project.ID.String()},
		} {
			m.rel, m.null = list.rel, nullOf("data.relationships."+list.rel+".data")
			m.count = "SELECT count(*) FROM " + list.table + " WHERE variable_set_id = ?"
			m.rows = "INSERT INTO " + list.table + " (variable_set_id, " + list.column + ") VALUES (?, '" + list.holds + "') ON CONFLICT DO NOTHING"
			add(m)
		}
		add(referenceMember{
			route: route, path: path, typ: "varsets", rel: "parent",
			table: "variable_sets", column: "organization_id", id: varset.ID, value: org.ID,
			null: nullOf("data.relationships.parent.data"), empty: refusal{http.StatusUnprocessableEntity, "The organization or project that owns a variable set cannot be changed"},
		})
	}
	for _, list := range []struct{ rel, table, column, holds string }{
		{"allowed-workspaces", "agent_pool_allowed_workspaces", "workspace_id", workspace.ID},
		{"allowed-projects", "agent_pool_allowed_projects", "project_id", project.ID.String()},
		{"excluded-workspaces", "agent_pool_excluded_workspaces", "workspace_id", workspace.ID},
	} {
		add(referenceMember{
			route: "agent pool", path: at("agent-pools/%s", pool.ID), typ: "agent-pools", rel: list.rel, id: pool.ID,
			null:  refusal{http.StatusUnprocessableEntity, "relationship " + list.rel + " must carry a data array"},
			count: "SELECT count(*) FROM " + list.table + " WHERE agent_pool_id = ?",
			rows:  "INSERT INTO " + list.table + " (agent_pool_id, " + list.column + ") VALUES (?, '" + list.holds + "') ON CONFLICT DO NOTHING",
		})
	}
	return f
}

// stored reads the reference as text: sqlNull for a column without a value, the number of rows for a
// list.
func (f *nullReferences) stored(t *testing.T, m referenceMember) string {
	t.Helper()
	var got *string
	query := fmt.Sprintf("SELECT %s::text FROM %s WHERE id = ?", m.column, m.table)
	if m.count != "" {
		query = strings.Replace(m.count, "count(*)", "count(*)::text", 1)
	}
	if err := f.db.Raw(query, m.id).Scan(&got).Error; err != nil {
		t.Fatalf("reading the reference: %v", err)
	}
	if got == nil {
		return sqlNull
	}
	return *got
}

// none is what stored reports for a reference that was cleared.
func (m referenceMember) none() string {
	if m.count != "" {
		return "0"
	}
	return sqlNull
}

// reset puts the reference back to its value.
func (f *nullReferences) reset(t *testing.T, m referenceMember) {
	t.Helper()
	if m.count != "" {
		if err := f.db.Exec(m.rows, m.id).Error; err != nil {
			t.Fatalf("filling the list: %v", err)
		}
		return
	}
	if m.setup != "" {
		if err := f.db.Exec(m.setup, m.id).Error; err != nil {
			t.Fatalf("preparing the row: %v", err)
		}
	}
	if err := f.db.Exec(fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ?", m.table, m.column), m.value, m.id).Error; err != nil {
		t.Fatalf("setting the reference: %v", err)
	}
}

// answered is what an update did: its status, its document and the audit events it recorded.
type answered struct {
	status int
	doc    map[string]any
	audit  []string
}

// detail is the answer's error detail, "" for a success.
func (a answered) detail() string {
	errs, _ := a.doc["errors"].([]any)
	if len(errs) == 0 {
		return ""
	}
	first, _ := errs[0].(map[string]any)
	detail, _ := first["detail"].(string)
	return detail
}

func (f *nullReferences) patch(t *testing.T, m referenceMember, value string) (answered, string) {
	t.Helper()
	var before int64
	if err := f.db.Raw("SELECT coalesce(max(seq), 0) FROM public.audit_logs").Scan(&before).Error; err != nil {
		t.Fatal(err)
	}
	rec := f.send(t, http.MethodPatch, m.path, m.body(value))
	out := answered{status: rec.Code}
	if err := json.Unmarshal(rec.Body.Bytes(), &out.doc); err != nil {
		t.Fatalf("the answer is not a document: %v: %s", err, rec.Body)
	}
	if data, ok := out.doc["data"].(map[string]any); ok {
		if attributes, ok := data["attributes"].(map[string]any); ok {
			// The times of the change, to the second.
			delete(attributes, "updated-at")
			delete(attributes, "latest-change-at")
		}
	}
	for _, e := range f.events(t, "seq > ?", before) {
		out.audit = append(out.audit, strings.Join([]string{e.Action, e.ResourceType, str(e.ResourceID), str(e.Details)}, " "))
	}
	return out, rec.Body.String()
}

// Every member of an update that names another object: null clears it exactly as an empty value does
// or is refused with an answer that names it, and a member that is not sent changes nothing (#1660).
func TestNullInAnUpdateClearsOrIsRefused(t *testing.T) {
	f := newNullReferences(t)
	for _, m := range f.members {
		t.Run(m.name(), func(t *testing.T) {
			f.reset(t, m)
			before := f.stored(t, m)
			if before == m.none() || before == "" {
				t.Fatal("the reference is empty before the test")
			}

			absent, body := f.patch(t, m, "")
			wantAbsentStatus := http.StatusOK
			if m.route == "workspace ssh-key" {
				wantAbsentStatus = http.StatusUnprocessableEntity
				if !strings.Contains(absent.detail(), "data.attributes.id") {
					t.Errorf("not sent: missing attribute detail: %s", body)
				}
			}
			if stored := f.stored(t, m); absent.status != wantAbsentStatus || stored != before {
				t.Errorf("not sent: %d, stored %q, want %d and %q: %s", absent.status, stored, wantAbsentStatus, before, body)
			}

			check := func(value string, refused refusal) answered {
				t.Helper()
				f.reset(t, m)
				got, body := f.patch(t, m, value)
				stored := f.stored(t, m)
				if refused == (refusal{}) {
					if got.status != http.StatusOK || stored != m.none() {
						t.Errorf("%s: %d, stored %q, want 200 and %q: %s", value, got.status, stored, m.none(), body)
					}
					return got
				}
				if got.status != refused.status || stored != before {
					t.Errorf("%s: %d, stored %q, want %d and %q: %s", value, got.status, stored, refused.status, before, body)
				}
				if detail := got.detail(); !strings.Contains(detail, refused.detail) {
					t.Errorf("%s is refused with %q, want it to say %q", value, detail, refused.detail)
				}
				return got
			}
			null := check("null", m.null)
			if m.table == "projects" && len(null.audit) != 1 {
				t.Errorf("null recorded %d audit events, want the update's one: %v", len(null.audit), null.audit)
			}
			empty := check(m.emptyValue(), m.empty)
			if m.null == (refusal{}) && m.empty == (refusal{}) && !reflect.DeepEqual(null, empty) {
				t.Errorf("null and an empty value are answered differently:\nnull  %+v\nempty %+v", null, empty)
			}
		})
	}
}

// A caller without the permission to update the object is refused for a null as for an empty value,
// before anything is cleared.
func TestNullNeedsTheUpdatesPermission(t *testing.T) {
	f := newNullReferences(t)
	f.token = f.outsider
	for _, m := range f.members {
		t.Run(m.name(), func(t *testing.T) {
			f.reset(t, m)
			before := f.stored(t, m)
			for _, value := range []string{"null", m.emptyValue()} {
				if value == `""` && m.empty.status == http.StatusBadRequest {
					continue // not a value of the member's type, so the body is refused as it is read
				}
				got, body := f.patch(t, m, value)
				if got.status != http.StatusForbidden || f.stored(t, m) != before {
					t.Errorf("%s: %d, stored %q, want 403 and %q: %s", value, got.status, f.stored(t, m), before, body)
				}
			}
		})
	}
}

// Only a constructed inventory has input inventories, and a null for them is refused by name on every
// type instead of being ignored.
func TestNullInputInventoriesAreRefusedOnEveryType(t *testing.T) {
	f := newNullReferences(t)
	seen := map[string]bool{}
	for _, m := range f.members {
		if m.typ != "ansible-inventories" || seen[m.path] {
			continue
		}
		seen[m.path] = true
		m.attr, m.rel = "input-inventory-ids", ""
		t.Run(m.name(), func(t *testing.T) {
			want := nullOf("data.attributes.input-inventory-ids")
			if got, body := f.patch(t, m, "null"); got.status != want.status || !strings.Contains(got.detail(), want.detail) {
				t.Errorf("null: %d, want %d and %q: %s", got.status, want.status, want.detail, body)
			}
		})
	}
	if len(seen) != 4 {
		t.Errorf("checked %d inventories, want one of each type", len(seen))
	}
}

// An empty identity provider group in a create stores no value: the column is unique, so a second
// team created with an empty string would collide with the first.
func TestTeamsCreatedWithoutAGroupStoreNone(t *testing.T) {
	f := newNullReferences(t)
	for _, value := range []string{`""`, `""`, "null"} {
		name := "team-" + uuid.NewString()[:8]
		rec := f.send(t, http.MethodPost, "/api/v2/organizations/"+f.org+"/teams",
			fmt.Sprintf(`{"data":{"type":"teams","attributes":{"name":%q,"sso-team-id":%s}}}`, name, value))
		if rec.Code != http.StatusCreated {
			t.Errorf("creating a team with sso-team-id %s: %d, want 201: %s", value, rec.Code, rec.Body)
			continue
		}
		var none bool
		if err := f.db.Raw("SELECT sso_team_id IS NULL FROM teams WHERE name = ?", name).Scan(&none).Error; err != nil {
			t.Fatal(err)
		}
		if !none {
			t.Errorf("sso-team-id %s is stored as a value, want NULL", value)
		}
	}
}

// What the default then means is validated for null as for an empty value: a level that runs on
// agents needs its pool, a pull Secret Stackweaver creates needs its credential.
func TestNullIsValidatedLikeAnEmptyValue(t *testing.T) {
	f := newNullReferences(t)
	for _, m := range f.members {
		switch {
		case m.table == "projects" && m.attr == "default-agent-pool-id":
			m.setup = "UPDATE projects SET default_execution_mode = 'agent' WHERE id = ?"
		case m.table == "organizations" && m.rel == "default-agent-pool":
			m.setup = "UPDATE organizations SET default_execution_mode = 'agent' WHERE id = ?"
		case m.table == "pull_secrets":
			m.also = ""
			m.setup = "UPDATE pull_secrets SET reference = false WHERE id = ?"
		default:
			continue
		}
		t.Run(m.name(), func(t *testing.T) {
			for _, value := range []string{"null", m.emptyValue()} {
				f.reset(t, m)
				before := f.stored(t, m)
				got, body := f.patch(t, m, value)
				if got.status != http.StatusUnprocessableEntity || f.stored(t, m) != before {
					t.Errorf("%s: %d, stored %q, want 422 and %q: %s", value, got.status, f.stored(t, m), before, body)
				}
			}
		})
	}
}

// A workspace without a connection accepts the null its reads show, and an inventory outside a
// project accepts a null project: neither asks for a change.
func TestNullOfAnEmptyFixedReferenceIsAccepted(t *testing.T) {
	f := newNullReferences(t)
	for _, m := range f.members {
		if m.attr != "vcs-connection-id" && (m.table != "ansible_inventories" || m.rel != "project") {
			continue
		}
		t.Run(m.name(), func(t *testing.T) {
			m.value = nil
			f.reset(t, m)
			if got, body := f.patch(t, m, "null"); got.status != http.StatusOK {
				t.Errorf("null: %d, want 200: %s", got.status, body)
			}
		})
	}
}

// A create reads a null reference as one that was not sent.
func TestNullInACreateIsNotSent(t *testing.T) {
	f := newNullReferences(t)
	for path, body := range map[string]string{
		"/api/v2/organizations/" + f.org + "/run-images":           `{"data":{"type":"run-images","attributes":{"name":"created","kind":"tofu","image":"registry.test/tofu:2","registry-credential-id":null}}}`,
		"/api/v2/organizations/" + f.org + "/workspaces":           `{"data":{"type":"workspaces","attributes":{"name":"created","run-image-id":null,"identity-binding-id":null,"agent-pool-id":null,"vcs-connection-id":null}}}`,
		"/api/v2/agent-pools/" + f.pool.String() + "/pull-secrets": `{"data":{"type":"pull-secrets","attributes":{"name":"created","secret-name":"created","registry":"registry.test","reference":true,"registry-credential-id":null}}}`,
	} {
		if rec := f.send(t, http.MethodPost, path, body); rec.Code != http.StatusCreated {
			t.Errorf("POST %s: %d, want 201: %s", path, rec.Code, rec.Body)
		}
	}
}
