// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A credential type that credentials use keeps its inputs and cannot be deleted (#991, D1), also when the
// credential is created at the same moment.

//go:build integration

package ansible_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func (f *typesFixture) credentialsPath() string {
	return "/api/v2/organizations/" + f.org.Name + "/ansible/credentials"
}

// customDocument is a request document of an organization-wide credential of the type.
func customDocument(name, typeID string, inputs object) object {
	return object{"data": object{
		"type":       "ansible-credentials",
		"attributes": object{"name": name, "credential-type": "custom", "inputs": inputs},
		"relationships": object{
			"project":         object{"data": nil},
			"credential-type": object{"data": object{"type": "ansible-credential-types", "id": typeID}},
		},
	}}
}

// oneField is the inputs of a type with a single required text field.
func oneField(id string) object {
	return object{"fields": []any{object{"id": id, "label": "Field", "type": "string"}}, "required": []any{id}}
}

func TestCredentialTypes_InUse(t *testing.T) {
	f := newTypesFixture(t)
	id, path := f.newType(t, monitoring("Monitoring"))
	credential := decoded[typeResource](t, f.want(t, http.StatusCreated, f.manager, http.MethodPost, f.credentialsPath(),
		customDocument("in-use", id, object{"address": "https://monitoring.example.test", "token": "in-use-token"})))

	refused := f.want(t, http.StatusConflict, f.manager, http.MethodPatch, path, typeDocument(object{"inputs": oneField("other"), "description": "Changed"}))
	f.want(t, http.StatusConflict, f.manager, http.MethodDelete, path, nil)
	read := decoded[typeResource](t, f.want(t, http.StatusOK, f.manager, http.MethodGet, path, nil))
	if fields, _ := read.Attributes.Inputs["fields"].([]any); len(fields) != 2 || read.Attributes.Description != "The monitoring service" {
		t.Errorf("after the refusal %s the type is %+v, want it unchanged", refused, read.Attributes)
	}

	// The injectors, the name and the same inputs, whatever their order, can be saved.
	same := monitoring("Renamed")
	same["injectors"] = object{"env": object{"MONITORING_KEY": "{{ token }}"}}
	f.want(t, http.StatusOK, f.manager, http.MethodPatch, path, typeDocument(same))

	f.want(t, http.StatusNoContent, f.manager, http.MethodDelete, "/api/v2/ansible/credentials/"+credential.ID, nil)
	f.want(t, http.StatusOK, f.manager, http.MethodPatch, path, typeDocument(object{"inputs": oneField("other")}))
	f.want(t, http.StatusNoContent, f.manager, http.MethodDelete, path, nil)
}

// An organization with a type in use is removed whole when it is purged.
func TestCredentialTypes_InUseGoWithTheOrganization(t *testing.T) {
	f := newTypesFixture(t)
	id, _ := f.newType(t, monitoring("Monitoring"))
	f.want(t, http.StatusCreated, f.manager, http.MethodPost, f.credentialsPath(), customDocument("in-use", id, object{"address": "a", "token": "b"}))
	if err := f.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Unscoped().Delete(&models.Organization{}, "id = ?", f.org.ID).Error; err != nil {
			return err
		}
		var left int64
		if err := tx.Model(&models.AnsibleCredentialType{}).Where("organization_id = ?", f.org.ID).Count(&left).Error; err != nil || left != 0 {
			return fmt.Errorf("%d types are left (%w)", left, err)
		}
		return nil
	}); err != nil {
		t.Errorf("deleting the organization: %v", err)
	}
}

// waitBlocked waits until n sessions wait for a lock, directly or behind one another, that the session
// holder has.
func (f *typesFixture) waitBlocked(t *testing.T, holder, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked int
		if err := f.db.Raw(`WITH RECURSIVE waiting(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND ? = ANY(pg_blocking_pids(pid))
			UNION SELECT a.pid FROM pg_stat_activity a JOIN waiting w ON w.pid = ANY(pg_blocking_pids(a.pid)) WHERE a.wait_event_type = 'Lock'
		) SELECT count(*) FROM waiting`, holder).Scan(&blocked).Error; err != nil {
			t.Fatalf("reading the waiting sessions: %v", err)
		}
		if blocked >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d requests wait for the type's row, want %d: a request decides without the lock", blocked, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// overlapping holds the type's row until both requests wait for it, the first in front of the second, and
// returns their statuses. Both are under way when the row is released, so each pass is a real overlap.
func (f *typesFixture) overlapping(t *testing.T, typeID string, first, second func() int) (firstStatus, secondStatus int) {
	t.Helper()
	tx := f.db.Begin()
	defer tx.Rollback()
	var holder int
	if err := tx.Raw("SELECT pg_backend_pid()").Scan(&holder).Error; err != nil {
		t.Fatalf("reading the session: %v", err)
	}
	if err := tx.Exec("SELECT 1 FROM ansible_credential_types WHERE id = ? FOR UPDATE", typeID).Error; err != nil {
		t.Fatalf("locking the type: %v", err)
	}
	answers := [2]chan int{make(chan int, 1), make(chan int, 1)}
	for i, request := range []func() int{first, second} {
		go func() { answers[i] <- request() }()
		f.waitBlocked(t, holder, i+1)
	}
	if err := tx.Rollback().Error; err != nil {
		t.Fatalf("releasing the type: %v", err)
	}
	return <-answers[0], <-answers[1]
}

// Whichever of a credential's create and an edit of its type's inputs comes first, a stored credential
// holds what the stored inputs ask for.
func TestCredentialTypes_CreateAgainstAnEditOfTheInputs(t *testing.T) {
	f := newTypesFixture(t)
	created, edited := 0, 0
	for i := range 100 {
		name := fmt.Sprintf("race-%d", i)
		id, path := f.newType(t, object{"name": name, "inputs": oneField("before")})
		status := func(method, path string, document object) func() int {
			return func() int { code, _ := f.send(t, f.manager, method, path, document); return code }
		}
		create := status(http.MethodPost, f.credentialsPath(), customDocument(name, id, object{"before": "value"}))
		edit := status(http.MethodPatch, path, typeDocument(object{"inputs": oneField("after")}))
		if i%2 == 0 {
			if createStatus, editStatus := f.overlapping(t, id, create, edit); createStatus != http.StatusCreated || editStatus != http.StatusConflict {
				t.Fatalf("pass %d, the create first: create %d, edit %d, want 201 and 409", i, createStatus, editStatus)
			}
			created++
		} else {
			if editStatus, createStatus := f.overlapping(t, id, edit, create); editStatus != http.StatusOK || createStatus != http.StatusUnprocessableEntity {
				t.Fatalf("pass %d, the edit first: edit %d, create %d, want 200 and 422", i, editStatus, createStatus)
			}
			edited++
		}
	}
	if created != 50 || edited != 50 {
		t.Errorf("the create was first %d times and the edit %d times, want 50 each", created, edited)
	}

	var rows []struct {
		Name, Inputs, TypeInputs string
	}
	if err := f.db.Raw(`SELECT c.name, c.inputs::text AS inputs, t.inputs::text AS type_inputs FROM ansible_credentials c
		JOIN ansible_credential_types t ON t.id = c.credential_type_id WHERE c.organization_id = ?`, f.org.ID).Scan(&rows).Error; err != nil {
		t.Fatalf("reading the credentials: %v", err)
	}
	if len(rows) != created {
		t.Errorf("%d credentials are stored, want %d", len(rows), created)
	}
	for _, row := range rows {
		var values map[string]any
		var declared struct {
			Fields   []struct{ ID string }
			Required []string
		}
		if err := json.Unmarshal([]byte(row.Inputs), &values); err != nil {
			t.Fatalf("decoding %s: %v", row.Inputs, err)
		}
		if err := json.Unmarshal([]byte(row.TypeInputs), &declared); err != nil {
			t.Fatalf("decoding %s: %v", row.TypeInputs, err)
		}
		for id := range values {
			if !slices.ContainsFunc(declared.Fields, func(field struct{ ID string }) bool { return field.ID == id }) {
				t.Errorf("%s holds %q, which its type %s does not declare", row.Name, id, row.TypeInputs)
			}
		}
		for _, id := range declared.Required {
			if _, held := values[id]; !held {
				t.Errorf("%s lacks %q, which its type requires", row.Name, id)
			}
		}
	}
}

// Of a credential's create and the delete of its type, the second finds what the first did.
func TestCredentialTypes_CreateAgainstADelete(t *testing.T) {
	f := newTypesFixture(t)
	for i := range 20 {
		name := "gone-" + uuid.NewString()[:8]
		id, path := f.newType(t, object{"name": name, "inputs": oneField("a")})
		create := func() int {
			code, _ := f.send(t, f.manager, http.MethodPost, f.credentialsPath(), customDocument(name, id, object{"a": "value"}))
			return code
		}
		remove := func() int { code, _ := f.send(t, f.manager, http.MethodDelete, path, nil); return code }
		if i%2 == 0 {
			if created, removed := f.overlapping(t, id, create, remove); created != http.StatusCreated || removed != http.StatusConflict {
				t.Fatalf("the create first: create %d, delete %d, want 201 and 409", created, removed)
			}
		} else if removed, created := f.overlapping(t, id, remove, create); removed != http.StatusNoContent || created != http.StatusNotFound {
			t.Fatalf("the delete first: delete %d, create %d, want 204 and 404", removed, created)
		}
	}
}
