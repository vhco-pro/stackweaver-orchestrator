// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

// A variable set's env variables reach every Ansible job of the projects it applies to. One that
// Ansible connects by or evaluates takes credential read in the projects whose job templates hold
// credentials, as the same variable on the template does.
//
//	go test -tags integration ./internal/api/v2/handlers/ -run 'TestVarsetCredentialDirection'

package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestVarsetCredentialDirection(t *testing.T) {
	f := setupVarsetAuthz(t)
	org, project := f.projA.OrganizationID, f.projA.ID
	sfx := uuid.NewString()[:8]

	// A job template of the project that holds a credential, and a global set with a connection variable.
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org, ProjectID: &project, Name: "vsdir-" + sfx, Type: models.InventoryTypeStatic}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project, Name: "vsdir-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "vsdir-" + sfx}
	credential := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org, ProjectID: &project, Name: "vsdir-" + sfx, Type: models.CredentialTypeMachineSSH}
	stored := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: f.orgVarset, Key: "ansible_user", Value: "deploy", Category: "env"}
	plain := &models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: f.orgVarset, Key: "release", Value: "1", Category: "env"}
	// The caller writes the organization's sets and reads no Ansible credential.
	setter := f.addMember(t)
	team := &models.Team{ID: uuid.New(), OrganizationID: org, Name: "vsdir-" + sfx}
	for _, row := range []any{
		inventory, playbook, template, credential, stored, plain, team,
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: setter.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageWorkspaces: true, ManageProjects: true},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	holds := func(on bool) {
		t.Helper()
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", template.ID)
		if on {
			if err := f.db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", template.ID, credential.ID).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		holds(false)
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetVariable{})
		f.db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
	})
	if err := f.db.Model(&models.VariableSet{}).Where("id = ?", f.orgVarset).Update("global", true).Error; err != nil {
		t.Fatal(err)
	}
	holds(true)

	vars := "/varsets/" + f.orgVarset + "/relationships/vars"
	doc := func(typ string, attrs map[string]any) string {
		raw, err := json.Marshal(map[string]any{"data": map[string]any{"type": typ, "attributes": attrs}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	want := func(what string, code, expected int, body string) {
		t.Helper()
		if code != expected {
			t.Errorf("%s = %d, want %d (%s)", what, code, expected, body)
		}
	}
	send := func(method, path, body string, as uuid.UUID) (int, string) {
		return varsetAnswer(t, f, method, path, body, as)
	}

	t.Run("inline sensitive environment variables", func(t *testing.T) {
		for _, tc := range []struct {
			name, key, value string
			status           int
		}{
			{"application variable", "APP_TOKEN", "application-secret", http.StatusCreated},
			{"Ansible connection variable", "ansible_user", "deploy", http.StatusForbidden},
		} {
			t.Run(tc.name, func(t *testing.T) {
				name := "vsdir-inline-" + uuid.NewString()[:8]
				raw, err := json.Marshal(map[string]any{"data": map[string]any{
					"type": "varsets", "attributes": map[string]any{"name": name, "global": true},
					"relationships": map[string]any{"vars": map[string]any{"data": []any{
						map[string]any{"type": "vars", "attributes": map[string]any{
							"key": tc.key, "value": tc.value, "category": "env", "sensitive": true,
						}},
					}}},
				}})
				if err != nil {
					t.Fatal(err)
				}
				code, body := send(http.MethodPost, "/organizations/"+f.orgName+"/varsets", string(raw), setter.ID)
				if code != tc.status {
					t.Fatalf("creating set = %d, want %d: %s", code, tc.status, body)
				}
				var sets []models.VariableSet
				if err := f.db.Preload("Variables").Where("organization_id = ? AND name = ?", org, name).Find(&sets).Error; err != nil {
					t.Fatal(err)
				}
				if tc.status == http.StatusForbidden {
					if !strings.Contains(body, "permission to use credentials") || len(sets) != 0 {
						t.Fatalf("refused create returned %s and stored %d sets", body, len(sets))
					}
					return
				}
				if len(sets) != 1 || len(sets[0].Variables) != 1 {
					t.Fatal("expected one stored set with one variable")
				}
				variable := sets[0].Variables[0]
				if variable.Key != tc.key || !variable.Sensitive || !variable.Encrypted || variable.Value == tc.value {
					t.Error("the application variable was not stored as sensitive and encrypted")
				}
			})
		}
	})

	refused := map[string]func() (int, string){
		"a new connection variable": func() (int, string) {
			return send(http.MethodPost, vars, doc("vars", map[string]any{"key": "ansible_host", "value": "198.51.100.7", "category": "env"}), setter.ID)
		},
		"a new escaped expression": func() (int, string) {
			return send(http.MethodPost, vars, doc("vars", map[string]any{"key": "motd", "value": `"\x7b\x7b lookup('env', 'HOME') }}"`, "category": "env"}), setter.ID)
		},
		"renaming a variable to a connection variable": func() (int, string) {
			return send(http.MethodPatch, vars+"/"+plain.ID, doc("vars", map[string]any{"key": "ansible_port"}), setter.ID)
		},
		"changing a connection variable": func() (int, string) {
			return send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"value": "root"}), setter.ID)
		},
		"deleting a connection variable": func() (int, string) { return send(http.MethodDelete, vars+"/"+stored.ID, "", setter.ID) },
		"making a set with a connection variable override": func() (int, string) {
			return send(http.MethodPatch, "/varsets/"+f.orgVarset, doc("varsets", map[string]any{"priority": true}), setter.ID)
		},
		"deleting a set with a connection variable": func() (int, string) { return send(http.MethodDelete, "/varsets/"+f.orgVarset, "", setter.ID) },
		"a new global set with a connection variable": func() (int, string) {
			raw, _ := json.Marshal(map[string]any{"data": map[string]any{
				"type": "varsets", "attributes": map[string]any{"name": "vsdir-new-" + uuid.NewString()[:8], "global": true},
				"relationships": map[string]any{"vars": map[string]any{"data": []any{
					map[string]any{"type": "vars", "attributes": map[string]any{"key": "ansible_host", "value": "198.51.100.7", "category": "env"}},
				}}},
			}})
			return send(http.MethodPost, "/organizations/"+f.orgName+"/varsets", string(raw), setter.ID)
		},
	}
	refused["renaming a set with a connection variable"] = func() (int, string) {
		return send(http.MethodPatch, "/varsets/"+f.orgVarset, doc("varsets", map[string]any{"name": "vsdir-renamed-" + sfx}), setter.ID)
	}
	for name, write := range refused {
		code, body := write()
		want(name+" without credential read", code, http.StatusForbidden, body)
		if !strings.Contains(body, "permission to use credentials") {
			t.Errorf("%s is refused without saying what it needs: %s", name, body)
		}
	}
	var set models.VariableSet
	if err := f.db.First(&set, "id = ?", f.orgVarset).Error; err != nil || set.Priority || !set.Global || strings.HasPrefix(set.Name, "vsdir-renamed-") {
		t.Errorf("refused writes changed the set: %+v (%v)", set, err)
	}
	var left int64
	f.db.Model(&models.VariableSetVariable{}).Where("variable_set_id = ? AND (key, value) IN (('ansible_user', 'deploy'), ('release', '1'))", f.orgVarset).Count(&left)
	if left != 2 {
		t.Errorf("refused writes left %d of the 2 stored variables as they were", left)
	}

	// What does not reach an Ansible job, or changes nothing, stays as it was.
	code, body := send(http.MethodPost, vars, doc("vars", map[string]any{"key": "ansible_host", "value": "198.51.100.7", "category": "terraform"}), setter.ID)
	want("a variable of that name for OpenTofu only", code, http.StatusCreated, body)
	code, body = send(http.MethodPost, vars, doc("vars", map[string]any{"key": "region", "value": "eu", "category": "env"}), setter.ID)
	want("an ordinary variable", code, http.StatusCreated, body)
	code, body = send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"key": "ansible_user", "value": "deploy", "description": "who connects"}), setter.ID)
	want("describing a connection variable, its key and value resent", code, http.StatusOK, body)
	code, body = send(http.MethodPatch, "/varsets/"+f.orgVarset, doc("varsets", map[string]any{"description": "edited"}), setter.ID)
	want("describing the set", code, http.StatusOK, body)

	// With credential read in the project.
	code, body = send(http.MethodPost, vars, doc("vars", map[string]any{"key": "ansible_port", "value": "2222", "category": "env"}), f.owner.ID)
	want("a new connection variable with credential read", code, http.StatusCreated, body)

	// A set that is not global directs only where it is attached: attaching it to the project, and
	// taking it away again, are held to the rule; a project without credentials is not.
	if err := f.db.Model(&models.VariableSet{}).Where("id = ?", f.orgVarset).Update("global", false).Error; err != nil {
		t.Fatal(err)
	}
	other := &models.Project{ID: uuid.New(), OrganizationID: org, Name: "vsdir-other-" + sfx}
	if err := f.db.Create(other).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetProject{})
		f.db.Where("id = ?", other.ID).Delete(&models.Project{})
	})
	projects := func(ids ...uuid.UUID) string {
		refs := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			refs = append(refs, map[string]any{"type": "projects", "id": id.String()})
		}
		raw, _ := json.Marshal(map[string]any{"data": refs})
		return string(raw)
	}
	attach := "/varsets/" + f.orgVarset + "/relationships/projects"
	code, body = send(http.MethodPost, attach, projects(other.ID), setter.ID)
	want("attaching the set to a project without credentials", code, http.StatusNoContent, body)
	code, body = send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"value": "root"}), setter.ID)
	want("changing a connection variable of a set that reaches no credentials", code, http.StatusOK, body)
	code, body = send(http.MethodPost, attach, projects(project), setter.ID)
	want("attaching the set to the project whose template holds credentials", code, http.StatusForbidden, body)
	code, body = send(http.MethodPatch, "/varsets/"+f.orgVarset, `{"data":{"type":"varsets","attributes":{},"relationships":{"projects":{"data":[{"type":"projects","id":"`+project.String()+`"}]}}}}`, setter.ID)
	want("replacing the set's projects with the one whose template holds credentials", code, http.StatusForbidden, body)
	code, body = send(http.MethodPost, attach, projects(project), f.owner.ID)
	want("attaching it with credential read", code, http.StatusNoContent, body)
	code, body = send(http.MethodDelete, attach, projects(project), setter.ID)
	want("taking the set away from that project without credential read", code, http.StatusForbidden, body)

	// A request that leaves the set where it applies changes nothing and asks for nothing: a link
	// that exists sent again, the same list of projects, and taking away a link that is not there.
	absent := &models.Project{ID: uuid.New(), OrganizationID: org, Name: "vsdir-absent-" + sfx}
	if err := f.db.Create(absent).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.db.Where("id = ?", absent.ID).Delete(&models.Project{}) })
	code, body = send(http.MethodPost, attach, projects(project), setter.ID)
	want("attaching a project the set is already attached to", code, http.StatusNoContent, body)
	code, body = send(http.MethodPatch, "/varsets/"+f.orgVarset, `{"data":{"type":"varsets","attributes":{},"relationships":{"projects":{"data":[{"type":"projects","id":"`+
		project.String()+`"},{"type":"projects","id":"`+other.ID.String()+`"}]}}}}`, setter.ID)
	want("sending the set's own list of projects again", code, http.StatusOK, body)
	code, body = send(http.MethodDelete, attach, projects(absent.ID), setter.ID)
	want("taking the set away from a project it is not attached to", code, http.StatusNoContent, body)
	var attached int64
	f.db.Model(&models.VariableSetProject{}).Where("variable_set_id = ?", f.orgVarset).Count(&attached)
	if attached != 2 {
		t.Errorf("the set is attached to %d projects, want the same 2", attached)
	}

	// A value that is not shown is never confirmed: the same value sent again counts as a change.
	if err := f.db.Model(&models.VariableSetVariable{}).Where("id = ?", stored.ID).Updates(map[string]any{"value": "deploy", "sensitive": true, "encrypted": false}).Error; err != nil {
		t.Fatal(err)
	}
	code, body = send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"value": "deploy"}), setter.ID)
	want("sending a sensitive connection variable's own value", code, http.StatusForbidden, body)
	if err := f.db.Model(&models.VariableSetVariable{}).Where("id = ?", stored.ID).Update("sensitive", false).Error; err != nil {
		t.Fatal(err)
	}

	// No job template holds a credential now, but a job of the project ran with one, and a relaunch
	// runs with it again.
	holds(false)
	job := &models.AnsibleJob{ID: uuid.New(), ProjectID: project, InventoryID: inventory.ID, Status: models.AnsibleJobStatusSuccessful, Name: "vsdir-" + sfx}
	if err := f.db.Create(job).Error; err != nil {
		t.Fatal(err)
	}
	ran := func(on bool) {
		t.Helper()
		f.db.Exec("DELETE FROM ansible_job_credentials WHERE ansible_job_id = ?", job.ID)
		if on {
			if err := f.db.Exec("INSERT INTO ansible_job_credentials (ansible_job_id, ansible_credential_id) VALUES (?, ?)", job.ID, credential.ID).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		ran(false)
		f.db.Where("id = ?", job.ID).Delete(&models.AnsibleJob{})
	})
	ran(true)
	code, body = send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"value": "admin"}), setter.ID)
	want("changing a connection variable while a job of the project ran with credentials", code, http.StatusForbidden, body)
	ran(false)

	// Nothing in reach holds a credential: nothing to direct.
	code, body = send(http.MethodPatch, vars+"/"+stored.ID, doc("vars", map[string]any{"value": "root"}), setter.ID)
	want("changing a connection variable while nothing in reach holds credentials", code, http.StatusOK, body)
}

// Two writes of one caller cannot each pass on a state the other is about to change: an attach that
// starts while a connection variable is being added to the unattached set waits for it and is then
// judged with the variable there.
func TestVarsetCredentialDirection_AttachWaitsForAVariableBeingAdded(t *testing.T) {
	f := setupVarsetAuthz(t)
	org, project := f.projA.OrganizationID, f.projA.ID
	sfx := uuid.NewString()[:8]
	inventory := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: org, ProjectID: &project, Name: "vsrace-" + sfx, Type: models.InventoryTypeStatic}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project, Name: "vsrace-" + sfx, PlaybookPath: "site.yml", SourceMode: "cached"}
	template := &models.AnsibleJobTemplate{ID: uuid.New(), ProjectID: project, PlaybookID: playbook.ID, InventoryID: inventory.ID, Name: "vsrace-" + sfx}
	credential := &models.AnsibleCredential{ID: uuid.New(), OrganizationID: org, ProjectID: &project, Name: "vsrace-" + sfx, Type: models.CredentialTypeMachineSSH}
	setter := f.addMember(t)
	team := &models.Team{ID: uuid.New(), OrganizationID: org, Name: "vsrace-" + sfx}
	for _, row := range []any{
		inventory, playbook, template, credential, team,
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: setter.ID},
		&models.TeamOrganizationAccess{ID: uuid.New(), TeamID: team.ID, ManageWorkspaces: true, ManageProjects: true},
	} {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	if err := f.db.Exec("INSERT INTO ansible_job_template_credentials (ansible_job_template_id, ansible_credential_id) VALUES (?, ?)", template.ID, credential.ID).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ?", template.ID)
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetProject{})
		f.db.Where("variable_set_id = ?", f.orgVarset).Delete(&models.VariableSetVariable{})
		f.db.Where("id = ?", template.ID).Delete(&models.AnsibleJobTemplate{})
		f.db.Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		f.db.Where("id = ?", inventory.ID).Delete(&models.AnsibleInventory{})
		f.db.Where("id = ?", credential.ID).Delete(&models.AnsibleCredential{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
	})

	// The other write, held open: it has the set's lock and has added the variable, uncommitted.
	adding := f.db.Begin()
	t.Cleanup(func() { adding.Rollback() })
	var locked models.VariableSet
	if err := adding.Raw("SELECT * FROM variable_sets WHERE id = ? FOR UPDATE", f.orgVarset).Scan(&locked).Error; err != nil {
		t.Fatal(err)
	}
	if err := adding.Create(&models.VariableSetVariable{ID: "var-" + uuid.NewString()[:16], VariableSetID: f.orgVarset, Key: "ansible_host", Value: "198.51.100.7", Category: "env"}).Error; err != nil {
		t.Fatal(err)
	}

	type answer struct {
		code int
		body string
	}
	done := make(chan answer, 1)
	go func() {
		code, body := varsetAnswer(t, f, http.MethodPost, "/varsets/"+f.orgVarset+"/relationships/projects",
			`{"data":[{"type":"projects","id":"`+project.String()+`"}]}`, setter.ID)
		done <- answer{code, body}
	}()
	// The attach must be waiting on the set's row, not answered.
	waiting := false
	for range 100 {
		var n int64
		if err := f.db.Raw(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query ILIKE '%variable_sets%' AND query ILIKE '%FOR UPDATE%' AND datname = current_database()`).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			waiting = true
			break
		}
		select {
		case got := <-done:
			t.Fatalf("the attach answered %d (%s) while the variable was being added, want it to wait for the set's lock", got.code, got.body)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !waiting {
		t.Fatal("the attach never waited on the set's row lock")
	}
	if err := adding.Commit().Error; err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.code != http.StatusForbidden || !strings.Contains(got.body, "permission to use credentials") {
		t.Errorf("the attach answered %d (%s), want 403: the set holds a connection variable once the other write is in", got.code, got.body)
	}
	var attached int64
	f.db.Model(&models.VariableSetProject{}).Where("variable_set_id = ?", f.orgVarset).Count(&attached)
	if attached != 0 {
		t.Errorf("the refused attach left %d attachments", attached)
	}
}

// An OpenTofu variable whose value cannot be read does not make its set one that directs.
func TestVarsetVariableDirects_OpenTofuVariableThatCannotBeRead(t *testing.T) {
	h := &VariableSetHandlerV2{}
	if h.varsetVariableDirects(&models.VariableSetVariable{Key: "TF_TOKEN", Value: "ciphertext", Category: "terraform", Encrypted: true}) {
		t.Error("an unreadable terraform-category variable counts as one that directs Ansible credentials")
	}
	if !h.varsetVariableDirects(&models.VariableSetVariable{Key: "release", Value: "ciphertext", Category: "env", Encrypted: true}) {
		t.Error("an unreadable env variable does not count as one that directs")
	}
	env := "env"
	if !h.varsetVariableChanges(&models.VariableSetVariable{Key: "TF_TOKEN", Value: "ciphertext", Category: "terraform", Encrypted: true}, nil, nil, &env) {
		t.Error("giving an unreadable variable the category a job reads does not count as a change")
	}
}

// A value that is not shown is never read to decide an answer: a sensitive variable a job would
// receive counts as one that directs, whatever it holds.
func TestVarsetVariableDirects_AHiddenValueIsNotRead(t *testing.T) {
	h := &VariableSetHandlerV2{}
	for name, v := range map[string]*models.VariableSetVariable{
		"an ordinary value": {Key: "release", Value: "1", Category: "env", Sensitive: true},
		"an expression":     {Key: "release", Value: "{{ lookup('env', 'HOME') }}", Category: "env", Sensitive: true},
	} {
		if !h.varsetVariableDirects(v) {
			t.Errorf("a sensitive env variable holding %s is judged by its value", name)
		}
	}
	if h.varsetVariableDirects(&models.VariableSetVariable{Key: "release", Value: "1", Category: "terraform", Sensitive: true}) {
		t.Error("a sensitive OpenTofu variable counts as directing; it reaches no Ansible job")
	}
}
