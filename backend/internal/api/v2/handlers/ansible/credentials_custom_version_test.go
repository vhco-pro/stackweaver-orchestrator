//go:build integration

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

type versionedType struct {
	Attributes struct {
		InputsVersion string `json:"inputs-version"`
	} `json:"attributes"`
}

// tokenField is the inputs of a type with a token that is a secret or is not.
func tokenField(secret bool) object {
	return object{"fields": []any{object{"id": "token", "label": "Token", "type": "string", "secret": secret}}}
}

// filledInFor names the version of a type's inputs in a credential's document.
func filledInFor(document object, version string) object {
	document["data"].(object)["attributes"].(object)["inputs-version"] = version
	return document
}

// A client that names the version of the inputs it filled in never has a secret stored for other ones: the
// field may have stopped being a secret meanwhile (#991, D3).
func TestCustomCredentials_NameTheInputsTheyAreFor(t *testing.T) {
	r := &recorder{typesFixture: newTypesFixture(t)}
	typeID, typePath := r.newType(t, object{"name": "Versioned", "inputs": tokenField(true), "injectors": object{}})
	version := func(body string) string { return decoded[versionedType](t, body).Attributes.InputsVersion }
	first := version(r.want(t, http.StatusOK, r.reader, http.MethodGet, typePath, nil))
	patch := func(attributes object) object {
		return object{"data": object{"type": "ansible-credential-types", "attributes": attributes}}
	}
	if got := version(r.want(t, http.StatusOK, r.manager, http.MethodPatch, typePath, patch(object{"name": "Renamed", "injectors": object{"env": object{"A": "{{ token }}"}}}))); got != first || first == "" {
		t.Errorf("a change of the name and the injectors gives the version %q, want %q", got, first)
	}

	changed := func(name string, document object) {
		t.Helper()
		body := r.want(t, http.StatusConflict, r.manager, http.MethodPost, r.credentialsPath(), document)
		if !strings.Contains(body, `"code":"credential-type-changed"`) {
			t.Errorf("%s is refused with %s, want the code credential-type-changed", name, body)
		}
	}
	// The create waits for the edit, and finds what the edit left.
	edited, created := r.overlapping(t, typeID, func() int {
		status, _ := r.send(t, r.manager, http.MethodPatch, typePath, patch(object{"inputs": tokenField(false)}))
		return status
	}, func() int {
		status, _ := r.send(t, r.manager, http.MethodPost, r.credentialsPath(), filledInFor(customDocument("late", typeID, object{"token": firstToken}), first))
		return status
	})
	if edited != http.StatusOK || created != http.StatusConflict {
		t.Errorf("the edit answers %d and a create for the inputs before it %d, want 200 and 409", edited, created)
	}
	changed("a create for the earlier inputs", filledInFor(customDocument("late", typeID, object{"token": firstToken}), first))
	var stored int64
	if r.db.Model(&models.AnsibleCredential{}).Where("organization_id = ?", r.org.ID).Count(&stored); stored != 0 {
		t.Fatalf("%d credentials are stored after refused creates", stored)
	}

	second := version(r.want(t, http.StatusOK, r.reader, http.MethodGet, typePath, nil))
	if second == first {
		t.Error("other inputs have the same version")
	}
	credential := decoded[customResource](t, r.want(t, http.StatusCreated, r.manager, http.MethodPost, r.credentialsPath(),
		filledInFor(customDocument("current", typeID, object{"token": "public"}), second)))
	path := "/api/v2/ansible/credentials/" + credential.ID
	r.want(t, http.StatusConflict, r.manager, http.MethodPatch, path, filledInFor(change(object{"token": "other"}), first))
	r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, filledInFor(change(object{"token": "other"}), second))
	r.want(t, http.StatusUnprocessableEntity, r.manager, http.MethodPost, r.credentialsPath(), object{"data": object{
		"type": "ansible-credentials", "attributes": object{"name": "built-in", "credential-type": "ssh", "inputs-version": second},
		"relationships": object{"project": object{"data": nil}},
	}})
}

// A field whose stored value is sealed stays a secret, whatever its type says now and also for a client that
// names no version. The API lets no type change under a credential, so the test changes the row.
func TestCustomCredentials_ASealedFieldStaysSecret(t *testing.T) {
	r := &recorder{typesFixture: newTypesFixture(t)}
	typeID, _ := r.newType(t, object{"name": "Loosened", "inputs": tokenField(true), "injectors": object{}})
	created := decoded[customResource](t, r.want(t, http.StatusCreated, r.manager, http.MethodPost, r.credentialsPath(), customDocument("sealed", typeID, object{"token": firstToken})))
	if err := r.db.Exec(`UPDATE ansible_credential_types SET inputs = '{"fields":[{"id":"token","label":"Token"}]}' WHERE id = ?`, typeID).Error; err != nil {
		t.Fatal(err)
	}
	path := "/api/v2/ansible/credentials/" + created.ID
	answered := decoded[customResource](t, r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, change(object{"token": secondToken}))).Attributes
	if len(answered.Inputs) != 0 || !slices.Equal(answered.SecretInputsSet, []string{"token"}) {
		t.Errorf("answered inputs %v and secrets %v, want the token among the secrets only", answered.Inputs, answered.SecretInputsSet)
	}
	credential := r.stored(t, created.ID)
	if strings.Contains(string(credential.Inputs), "token") || credential.SecretInputs["token"] == "" || strings.Contains(credential.SecretInputs["token"], secondToken) {
		t.Errorf("stored inputs %s and a sealed token %q", credential.Inputs, credential.SecretInputs["token"])
	}
	if err := r.db.First(&credential.CustomType, "id = ?", typeID).Error; err != nil {
		t.Fatal(err)
	}
	opened, err := ansible.OpenCustomCredential(&credential, func(string) (string, error) { return secondToken, nil })
	if err != nil || opened.Values["token"] != secondToken || !slices.Equal(opened.SecretFields, []string{"token"}) {
		t.Errorf("a job is handed %+v (%v), want the token as a secret", opened, err)
	}
	r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, change(object{"token": nil}))
	if left := r.stored(t, created.ID).SecretInputs; len(left) != 0 {
		t.Errorf("a cleared field left %v", left)
	}
}
