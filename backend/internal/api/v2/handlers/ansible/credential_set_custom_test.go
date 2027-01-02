// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which credentials of a custom type a job template and a launch take together (#991, AC-06): one of a
// type, and none that sets a variable another credential or the platform sets.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialSet_Custom

//go:build integration

package ansible_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// setFixture is an organization with an inventory and the ways its credentials are named together.
type setFixture struct {
	*typesFixture
	inventory string
}

func newSetFixture(t *testing.T) *setFixture {
	f := &setFixture{typesFixture: newTypesFixture(t)}
	f.inventory = f.callbackFixture.inventory(t, "192.0.2.1").ID.String()
	return f
}

// credential stores a credential of a new custom type with the injectors.
func (f *setFixture) credential(t *testing.T, name string, injectors object) string {
	t.Helper()
	typeID, _ := f.newType(t, object{"name": name + " type", "inputs": oneField("value"), "injectors": injectors})
	return f.ofType(t, name, typeID)
}

func (f *setFixture) ofType(t *testing.T, name, typeID string) string {
	t.Helper()
	return decoded[typeResource](t, f.want(t, http.StatusCreated, f.manager, http.MethodPost, f.credentialsPath(),
		customDocument(name, typeID, object{"value": "x"}))).ID
}

func (f *setFixture) builtIn(t *testing.T, credential models.AnsibleCredential) string {
	t.Helper()
	credential.ID, credential.OrganizationID = uuid.New(), f.org.ID
	f.create(t, &credential)
	return credential.ID.String()
}

// document is a job template or a job of the fixture's project that names the credentials.
func (f *setFixture) document(kind string, credentials ...string) object {
	one := func(kind, id string) object { return object{"data": object{"type": kind, "id": id}} }
	named := []object{}
	for _, id := range credentials {
		named = append(named, object{"type": "ansible-credentials", "id": id})
	}
	return object{"data": object{
		"type":       kind,
		"attributes": object{"name": "set-" + uuid.NewString()[:8]},
		"relationships": object{
			"project":     one("projects", f.project.ID.String()),
			"playbook":    one("ansible-playbooks", f.playbook.ID.String()),
			"inventory":   one("ansible-inventories", f.inventory),
			"credentials": object{"data": named},
		},
	}}
}

// template creates a job template that holds the credentials, and returns its route.
func (f *setFixture) template(t *testing.T, credentials ...string) string {
	t.Helper()
	body := f.want(t, http.StatusCreated, f.manager, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/ansible/job-templates",
		f.document("ansible-job-templates", credentials...))
	return "/api/v2/ansible/job-templates/" + decoded[typeResource](t, body).ID
}

// held returns the sorted IDs of the credentials the job template holds.
func (f *setFixture) held(t *testing.T, template string) []string {
	t.Helper()
	ids := []string{}
	for _, credential := range decoded[[]typeResource](t, f.want(t, http.StatusOK, f.manager, http.MethodGet, template+"/credentials", nil)) {
		ids = append(ids, credential.ID)
	}
	slices.Sort(ids)
	return ids
}

// refused holds each way of naming second beside first to a refusal that names every one of names. The
// statuses are those of attach, replace, a create of a job template and a direct launch.
func (f *setFixture) refused(t *testing.T, attach int, first, second string, names ...string) {
	t.Helper()
	template := f.template(t, first)
	jobs := "/api/v2/organizations/" + f.org.Name + "/ansible/jobs"
	for way, answer := range map[string]func() (want, got int, body string){
		"attach": func() (int, int, string) {
			got, body := f.send(t, f.manager, http.MethodPost, template+"/credentials", object{"data": object{"type": "ansible-credentials", "id": second}})
			return attach, got, body
		},
		"replace": func() (int, int, string) {
			change := object{"data": object{"type": "ansible-job-templates", "relationships": object{"credentials": object{"data": []object{
				{"type": "ansible-credentials", "id": first}, {"type": "ansible-credentials", "id": second},
			}}}}}
			got, body := f.send(t, f.manager, http.MethodPatch, template, change)
			return http.StatusUnprocessableEntity, got, body
		},
		"create": func() (int, int, string) {
			got, body := f.send(t, f.manager, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/ansible/job-templates", f.document("ansible-job-templates", first, second))
			return http.StatusUnprocessableEntity, got, body
		},
		"launch": func() (int, int, string) {
			got, body := f.send(t, f.manager, http.MethodPost, jobs, f.document("ansible-jobs", first, second))
			if attach == http.StatusConflict { // a second credential of one type, as for the built-in kinds
				return http.StatusBadRequest, got, body
			}
			return http.StatusUnprocessableEntity, got, body
		},
	} {
		want, got, body := answer()
		if got != want {
			t.Errorf("%s: %d %s, want %d", way, got, body, want)
			continue
		}
		for _, name := range names {
			if !strings.Contains(body, name) {
				t.Errorf("%s is refused with %s, want it to name %s", way, body, name)
			}
		}
	}
	if held := f.held(t, template); !slices.Equal(held, []string{first}) {
		t.Errorf("after the refusals the job template holds %v, want %s alone", held, first)
	}
}

func TestCredentialSet_CustomTypes(t *testing.T) {
	f := newSetFixture(t)
	env := func(name string) object { return object{"env": object{name: "{{ value }}"}} }

	t.Run("a second credential of one type", func(t *testing.T) {
		typeID, _ := f.newType(t, object{"name": "Once", "inputs": oneField("value"), "injectors": object{"file": object{"template": "{{ value }}"}}})
		f.refused(t, http.StatusConflict, f.ofType(t, "once-a", typeID), f.ofType(t, "once-b", typeID), "Once", "once-a")
	})
	t.Run("two types that set one environment variable", func(t *testing.T) {
		f.refused(t, http.StatusUnprocessableEntity, f.credential(t, "env-a", env("SHARED_TOKEN")), f.credential(t, "env-b", env("SHARED_TOKEN")),
			"env-a", "env-b", "SHARED_TOKEN")
	})
	t.Run("two types that set one extra variable", func(t *testing.T) {
		vars := object{"extra_vars": object{"shared_var": "{{ value }}"}}
		f.refused(t, http.StatusUnprocessableEntity, f.credential(t, "vars-a", vars), f.credential(t, "vars-b", vars), "vars-a", "vars-b", "shared_var")
	})
	t.Run("a variable of a built-in credential", func(t *testing.T) {
		aws := f.builtIn(t, models.AnsibleCredential{Name: "aws-keys", Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "sealed", AWSSecretAccessKey: "sealed"})
		custom := f.credential(t, "own-aws", env("AWS_ACCESS_KEY_ID"))
		f.refused(t, http.StatusUnprocessableEntity, aws, custom, "aws-keys", "own-aws", "AWS_ACCESS_KEY_ID")
		f.refused(t, http.StatusUnprocessableEntity, custom, aws, "aws-keys", "own-aws", "AWS_ACCESS_KEY_ID")
	})
	t.Run("a variable of the platform", func(t *testing.T) {
		// The save refuses these names, so a stored one is from before the platform set the variable.
		machine := f.builtIn(t, models.AnsibleCredential{Name: "machine-a", Type: models.CredentialTypeMachineSSH})
		for column, tt := range map[string]struct{ injectors, name string }{
			"environment": {`{"env":{"KRB5CCNAME":"{{ value }}"}}`, "KRB5CCNAME"},
			"extra":       {`{"extra_vars":{"stackweaver_job_id":"{{ value }}"}}`, "stackweaver_job_id"},
		} {
			custom := f.credential(t, "platform-"+column, object{})
			if err := f.db.Exec("UPDATE ansible_credential_types SET injectors = ? WHERE organization_id = ? AND name = ?",
				tt.injectors, f.org.ID, "platform-"+column+" type").Error; err != nil {
				t.Fatal(err)
			}
			f.refused(t, http.StatusUnprocessableEntity, machine, custom, "platform-"+column, "the platform", tt.name)
		}
	})
	t.Run("a variable of the organization's own identity", func(t *testing.T) {
		machine := f.builtIn(t, models.AnsibleCredential{Name: "machine-b", Type: models.CredentialTypeMachineSSH})
		custom := f.credential(t, "own-role", env("AWS_ROLE_ARN"))
		f.template(t, machine, custom) // no identity, no clash

		configuration := &models.AWSOIDCConfiguration{OrganizationID: f.org.ID, RoleARN: "arn:aws:iam::000000000000:role/jobs"}
		f.create(t, configuration)
		defer f.db.Where("id = ?", configuration.ID).Delete(&models.AWSOIDCConfiguration{})
		f.refused(t, http.StatusUnprocessableEntity, machine, custom, "own-role", "the platform", "AWS_ROLE_ARN")
	})
	t.Run("a set that clashes since the organization has an identity", func(t *testing.T) {
		machine := f.builtIn(t, models.AnsibleCredential{Name: "machine-c", Type: models.CredentialTypeMachineSSH})
		custom := f.credential(t, "late-role", env("AWS_ROLE_ARN"))
		template := f.template(t, custom)
		configuration := &models.AWSOIDCConfiguration{OrganizationID: f.org.ID, RoleARN: "arn:aws:iam::000000000000:role/jobs"}
		f.create(t, configuration)
		defer f.db.Where("id = ?", configuration.ID).Delete(&models.AWSOIDCConfiguration{})
		status, body := f.send(t, f.manager, http.MethodPost, template+"/credentials", object{"data": object{"type": "ansible-credentials", "id": machine}})
		if status != http.StatusUnprocessableEntity || !strings.Contains(body, "late-role") || !strings.Contains(body, "AWS_ROLE_ARN") {
			t.Errorf("attaching to a set that clashes: %d %s, want 422 naming late-role and AWS_ROLE_ARN", status, body)
		}
		if held := f.held(t, template); !slices.Equal(held, []string{custom}) {
			t.Errorf("after the refusal the job template holds %v, want %s alone", held, custom)
		}
	})
}

// An edit that gives a built-in credential a variable is held to the job templates that hold it: their next
// launch would be refused.
func TestCredentialSet_EditAddsVariable(t *testing.T) {
	f := newSetFixture(t)
	env := func(name string) object { return object{"env": object{name: "{{ value }}"}} }
	azure := f.builtIn(t, models.AnsibleCredential{Name: "azure", Type: models.CredentialTypeAzure, AzureTenantID: "tenant"})
	custom := f.credential(t, "own-cloud", env("AZURE_CLOUD_ENVIRONMENT"))
	template := f.template(t, azure, custom)
	edit := func(attributes object) (int, string) {
		return f.send(t, f.manager, http.MethodPatch, "/api/v2/ansible/credentials/"+azure,
			object{"data": object{"type": "ansible-credentials", "attributes": attributes}})
	}
	cloud := object{"azure-cloud-environment": "AzureUSGovernment"}
	if status, body := edit(cloud); status != http.StatusUnprocessableEntity || !strings.Contains(body, "AZURE_CLOUD_ENVIRONMENT") || !strings.Contains(body, "1 job template") {
		t.Errorf("a cloud beside a custom credential that sets it: %d %s, want 422 naming the variable and one job template", status, body)
	}
	var stored models.AnsibleCredential
	if err := f.db.Take(&stored, "id = ?", azure).Error; err != nil || stored.AzureCloudEnvironment != "" {
		t.Errorf("the refused edit left the cloud %q (%v)", stored.AzureCloudEnvironment, err)
	}
	// Another edit is no concern of the set, nor is the cloud once the two no longer meet.
	if status, body := edit(object{"description": "changed"}); status != http.StatusOK {
		t.Errorf("an edit of the description: %d %s, want 200", status, body)
	}
	if err := f.db.Exec("DELETE FROM ansible_job_template_credentials WHERE ansible_job_template_id = ? AND ansible_credential_id = ?",
		template[strings.LastIndex(template, "/")+1:], custom).Error; err != nil {
		t.Fatal(err)
	}
	if status, body := edit(cloud); status != http.StatusOK {
		t.Errorf("a cloud after the custom credential is detached: %d %s, want 200", status, body)
	}
}

// Two custom types and the built-in kinds go together when each variable has one owner.
func TestCredentialSet_CustomTypesTogether(t *testing.T) {
	f := newSetFixture(t)
	set := []string{
		f.builtIn(t, models.AnsibleCredential{Name: "machine", Type: models.CredentialTypeMachineSSH}),
		// A credential without a secret key does not set the variable of one.
		f.builtIn(t, models.AnsibleCredential{Name: "aws", Type: models.CredentialTypeAWSAccessKey, AWSAccessKeyID: "sealed"}),
		f.credential(t, "first", object{"env": object{"FIRST": "{{ value }}", "AWS_SECRET_ACCESS_KEY": "{{ value }}"}, "file": object{"template": "a"}}),
		f.credential(t, "second", object{"env": object{"SECOND": "{{ value }}"}, "extra_vars": object{"FIRST": "{{ value }}"}, "file": object{"template": "b"}}),
	}
	template := f.template(t, set...)
	slices.Sort(set)
	if held := f.held(t, template); !slices.Equal(held, set) {
		t.Errorf("the job template holds %v, want %v", held, set)
	}

	// The set can be sent again as it is, and one of it attached again.
	same := f.document("ansible-job-templates", set...)
	f.want(t, http.StatusOK, f.manager, http.MethodPatch, template, same)
	f.want(t, http.StatusCreated, f.manager, http.MethodPost, template+"/credentials", object{"data": object{"type": "ansible-credentials", "id": set[0]}})
	f.want(t, http.StatusCreated, f.manager, http.MethodPost, "/api/v2/organizations/"+f.org.Name+"/ansible/jobs", f.document("ansible-jobs", set...))
	f.want(t, http.StatusCreated, f.manager, http.MethodPost, template+"/launch", object{"data": object{"type": "ansible-jobs", "attributes": object{}}})

	// The template's own list names the type.
	if body := f.want(t, http.StatusOK, f.reader, http.MethodGet, template+"/credentials", nil); !strings.Contains(body, `"credential-type-name":"first type"`) {
		t.Errorf("the job template's credentials are %s, want the name of the custom type", body)
	}
}

// An ad hoc command signs in to its hosts and takes nothing else.
func TestCredentialSet_CustomIsRefusedForAnAdHocCommand(t *testing.T) {
	f := newSetFixture(t)
	command := func(credential string) (int, string) {
		return f.send(t, f.manager, http.MethodPost, "/api/v2/ansible/inventories/"+f.inventory+"/actions/run-command", object{"data": object{
			"type": "ansible-jobs", "attributes": object{"module": "ping", "project-id": f.project.ID.String(), "credential-id": credential},
		}})
	}
	if status, body := command(f.credential(t, "custom", object{"env": object{"X": "{{ value }}"}})); status != http.StatusBadRequest || !strings.Contains(body, "custom type") {
		t.Errorf("an ad hoc command with a custom credential: %d %s, want 400 naming the custom type", status, body)
	}
	var stored int64
	if err := f.db.Model(&models.AnsibleJob{}).Where("project_id = ?", f.project.ID).Count(&stored).Error; err != nil || stored != 0 {
		t.Errorf("the refused command left %d jobs (%v)", stored, err)
	}
	machine := f.builtIn(t, models.AnsibleCredential{Name: "machine", Type: models.CredentialTypeMachineSSH})
	if status, body := command(machine); status != http.StatusCreated {
		t.Errorf("an ad hoc command with a machine credential: %d %s, want 201", status, body)
	}
}
