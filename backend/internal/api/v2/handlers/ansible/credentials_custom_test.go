// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Credentials of a type the organization defines (#991, D3): their values are checked against the type's
// fields, and a secret one is stored encrypted and never answered.

//go:build integration

package ansible_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// everyField is a type with a field of each kind.
func everyField(name string) object {
	return object{
		"name": name,
		"inputs": object{
			"fields": []any{
				object{"id": "address", "label": "Address", "type": "string"},
				object{"id": "region", "label": "Region", "choices": []any{"eu", "us"}, "default": "eu"},
				object{"id": "verify", "label": "Verify", "type": "boolean", "default": true},
				object{"id": "note", "label": "Note", "type": "string"},
				object{"id": "token", "label": "Token", "type": "string", "secret": true},
				object{"id": "spare", "label": "Spare token", "type": "string", "secret": true},
			},
			"required": []any{"address", "token"},
		},
		"injectors": object{"env": object{"CUSTOM_TOKEN": "{{ token }}"}},
	}
}

type customResource struct {
	ID         string `json:"id"`
	Attributes struct {
		Name            string         `json:"name"`
		CredentialType  string         `json:"credential-type"`
		Inputs          map[string]any `json:"inputs"`
		SecretInputsSet []string       `json:"secret-inputs-set"`
	} `json:"attributes"`
	Relationships struct {
		CredentialType struct {
			Data *struct{ ID, Type string } `json:"data"`
		} `json:"credential-type"`
	} `json:"relationships"`
}

// change is a request document that changes a credential's inputs.
func change(inputs object) object {
	return object{"data": object{"type": "ansible-credentials", "attributes": object{"inputs": inputs}}}
}

// The secret values of these tests. No answer may hold one.
const (
	firstToken  = "first-token-1f0c"
	secondToken = "second-token-77ab"
	spareToken  = "spare-token-90de"
	wrongToken  = "wrong-token-3c41"
)

// recorder keeps every answer of a test and fails on one that holds a secret value.
type recorder struct {
	*typesFixture
	answers int
}

func (r *recorder) want(t *testing.T, status int, token, method, path string, document any) string {
	t.Helper()
	body := r.typesFixture.want(t, status, token, method, path, document)
	r.answers++
	for _, secret := range []string{firstToken, secondToken, spareToken, wrongToken} {
		if strings.Contains(body, secret) {
			t.Errorf("%s %s answers a secret value: %s", method, path, body)
		}
	}
	return body
}

func (r *recorder) stored(t *testing.T, id string) models.AnsibleCredential {
	t.Helper()
	var credential models.AnsibleCredential
	if err := r.db.First(&credential, "id = ?", id).Error; err != nil {
		t.Fatalf("reading the credential: %v", err)
	}
	return credential
}

func TestCustomCredentials_KeepReplaceAndClear(t *testing.T) {
	r := &recorder{typesFixture: newTypesFixture(t)}
	typeID, typePath := r.newType(t, everyField("Every field"))

	created := decoded[customResource](t, r.want(t, http.StatusCreated, r.manager, http.MethodPost, r.credentialsPath(),
		customDocument("custom", typeID, object{"address": "a", "token": firstToken, "spare": spareToken})))
	path := "/api/v2/ansible/credentials/" + created.ID
	if data := created.Relationships.CredentialType.Data; created.Attributes.CredentialType != "custom" || data == nil || data.ID != typeID || data.Type != "ansible-credential-types" {
		t.Errorf("the credential is of type %q, related to %+v", created.Attributes.CredentialType, data)
	}
	check := func(body string, inputs object, secrets ...string) models.AnsibleCredential {
		t.Helper()
		answered := decoded[customResource](t, body).Attributes
		if !reflect.DeepEqual(answered.Inputs, inputs) || !slices.Equal(answered.SecretInputsSet, secrets) {
			t.Errorf("answered inputs %v with the secrets %v, want %v with %v", answered.Inputs, answered.SecretInputsSet, inputs, secrets)
		}
		stored := r.stored(t, created.ID)
		if strings.Contains(string(stored.Inputs), "token") || len(stored.SecretInputs) != len(secrets) {
			t.Errorf("stored inputs %s and secrets %v", stored.Inputs, slices.Collect(maps.Keys(stored.SecretInputs)))
		}
		for id, sealed := range stored.SecretInputs {
			if sealed == "" || strings.Contains(sealed, "-token-") {
				t.Errorf("the secret %s is stored as %q", id, sealed)
			}
		}
		return stored
	}
	// A field left out takes its default, and one without a default has no value.
	defaults := object{"address": "a", "region": "eu", "verify": true}
	first := check(r.want(t, http.StatusOK, r.reader, http.MethodGet, path, nil), defaults, "spare", "token")

	// What an update leaves out stays.
	kept := check(r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, change(object{"region": "us", "note": "n", "verify": false})),
		object{"address": "a", "region": "us", "verify": false, "note": "n"}, "spare", "token")
	if !reflect.DeepEqual(first.SecretInputs, kept.SecretInputs) {
		t.Error("an update that names no secret changed one")
	}
	check(r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, object{"data": object{"type": "ansible-credentials", "attributes": object{"description": "d"}}}),
		object{"address": "a", "region": "us", "verify": false, "note": "n"}, "spare", "token")

	// A value replaces, and null clears an optional field.
	replaced := check(r.want(t, http.StatusOK, r.manager, http.MethodPatch, path, change(object{"token": secondToken, "spare": nil, "note": nil})),
		object{"address": "a", "region": "us", "verify": false}, "token")
	if replaced.SecretInputs["token"] == kept.SecretInputs["token"] {
		t.Error("the sealed token did not change with its value")
	}

	// Nothing else names a value either: the lists, the filter and the type.
	for _, list := range []string{r.credentialsPath(), r.credentialsPath() + "?filter[type]=custom"} {
		if got := decoded[[]customResource](t, r.want(t, http.StatusOK, r.reader, http.MethodGet, list, nil)); len(got) != 1 || got[0].Relationships.CredentialType.Data == nil {
			t.Errorf("%s answers %+v", list, got)
		}
	}
	r.want(t, http.StatusOK, r.reader, http.MethodGet, typePath, nil)
	r.want(t, http.StatusOK, r.reader, http.MethodGet, r.typesPath(), nil)
}

func TestCustomCredentials_Refusals(t *testing.T) {
	r := &recorder{typesFixture: newTypesFixture(t)}
	typeID, _ := r.newType(t, everyField("Every field"))
	foreign := &models.AnsibleCredentialType{
		OrganizationID: r.neighbour.ID, Name: "Foreign", Inputs: []byte(`{"fields":[{"id":"address","label":"A"}]}`), Injectors: []byte(`{}`),
	}
	r.create(t, foreign)
	valid := object{"address": "a", "token": firstToken}
	created := decoded[customResource](t, r.want(t, http.StatusCreated, r.manager, http.MethodPost, r.credentialsPath(), customDocument("custom", typeID, valid)))
	path := "/api/v2/ansible/credentials/" + created.ID
	before := r.stored(t, created.ID)

	pointer := func(body string) string {
		var answer struct {
			Errors []struct{ Source struct{ Pointer string } }
		}
		if err := json.Unmarshal([]byte(body), &answer); err != nil || len(answer.Errors) != 1 {
			t.Fatalf("answered %s", body)
		}
		return answer.Errors[0].Source.Pointer
	}
	large := strings.Repeat("x", 64<<10+1)
	for _, tt := range []struct {
		name  string
		field string
		value any
	}{
		{"an unknown field", "password", wrongToken},
		{"a text that is a number", "address", 5},
		{"a secret that is a number", "token", 5},
		{"a secret that is a list", "token", []any{wrongToken}},
		{"a yes or no that is text", "verify", wrongToken},
		{"a value that is no choice", "region", wrongToken},
		{"a value over 64 KiB", "note", large},
		{"a secret over 64 KiB", "token", wrongToken + large},
		{"a NUL character", "note", "a\x00b"},
		{"a NUL character in a secret", "spare", "a\x00b"},
		{"a required field that is null", "address", nil},
		{"a required secret that is null", "token", nil},
		{"a required field that is empty", "address", ""},
		{"a required secret that is empty", "token", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inputs := maps.Clone(valid)
			inputs[tt.field] = tt.value
			for method, body := range map[string]string{
				"create": r.want(t, http.StatusUnprocessableEntity, r.manager, http.MethodPost, r.credentialsPath(), customDocument("refused", typeID, inputs)),
				"update": r.want(t, http.StatusUnprocessableEntity, r.manager, http.MethodPatch, path, change(object{tt.field: tt.value})),
			} {
				if got := pointer(body); got != "/data/attributes/inputs/"+tt.field || !strings.Contains(body, tt.field) || len(body) > 1000 {
					t.Errorf("the %s is refused with %.1000s, want the field %s", method, body, tt.field)
				}
			}
		})
	}

	missing := r.want(t, http.StatusUnprocessableEntity, r.manager, http.MethodPost, r.credentialsPath(), customDocument("refused", typeID, object{"token": firstToken}))
	if got := pointer(missing); got != "/data/attributes/inputs/address" {
		t.Errorf("a missing required field is refused at %s", got)
	}

	// A type of another organization is one that does not exist, for the create and by any ID.
	notFound := r.want(t, http.StatusNotFound, r.manager, http.MethodPost, r.credentialsPath(), customDocument("refused", foreign.ID.String(), object{"address": "a"}))
	if got := r.want(t, http.StatusNotFound, r.manager, http.MethodPost, r.credentialsPath(), customDocument("refused", uuid.NewString(), object{"address": "a"})); got != notFound {
		t.Errorf("a type of another organization answers %s, a missing one %s", notFound, got)
	}

	attributes := func(attributes object, relationships object) object {
		document := object{"name": "refused"}
		maps.Copy(document, attributes)
		return object{"data": object{"type": "ansible-credentials", "attributes": document, "relationships": relationships}}
	}
	related := func(id, kind string) object {
		return object{"project": object{"data": nil}, "credential-type": object{"data": object{"id": id, "type": kind}}}
	}
	none := object{"project": object{"data": nil}}
	for name, tt := range map[string]struct {
		method, path string
		document     object
		status       int
	}{
		"custom without a type":          {http.MethodPost, r.credentialsPath(), attributes(object{"credential-type": "custom"}, none), http.StatusUnprocessableEntity},
		"a type that is no ID":           {http.MethodPost, r.credentialsPath(), customDocument("refused", "x", valid), http.StatusNotFound},
		"another kind of relationship":   {http.MethodPost, r.credentialsPath(), attributes(object{"credential-type": "custom"}, related(typeID, "projects")), http.StatusBadRequest},
		"inputs on another kind":         {http.MethodPost, r.credentialsPath(), attributes(object{"credential-type": "ssh", "inputs": valid}, none), http.StatusUnprocessableEntity},
		"a type on another kind":         {http.MethodPost, r.credentialsPath(), attributes(object{"credential-type": "ssh"}, related(typeID, "ansible-credential-types")), http.StatusUnprocessableEntity},
		"inputs that are no object":      {http.MethodPatch, path, object{"data": object{"type": "ansible-credentials", "attributes": object{"inputs": []any{wrongToken}}}}, http.StatusUnprocessableEntity},
		"a built-in secret on a custom":  {http.MethodPost, r.credentialsPath(), attributes(object{"credential-type": "custom", "inputs": valid, "password": wrongToken}, related(typeID, "ansible-credential-types")), http.StatusUnprocessableEntity},
		"a built-in secret in an update": {http.MethodPatch, path, attributes(object{"password": wrongToken}, object{}), http.StatusUnprocessableEntity},
		"another type in an update":      {http.MethodPatch, path, attributes(object{}, object{"credential-type": object{"data": object{"id": foreign.ID.String(), "type": "ansible-credential-types"}}}), http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) { r.want(t, tt.status, r.manager, tt.method, tt.path, tt.document) })
	}

	after := r.stored(t, created.ID)
	if !reflect.DeepEqual(before.SecretInputs, after.SecretInputs) || string(before.Inputs) != string(after.Inputs) || after.Name != "custom" {
		t.Error("a refused update changed the credential")
	}
	var count int64
	if r.db.Model(&models.AnsibleCredential{}).Where("organization_id = ?", r.org.ID).Count(&count); count != 1 {
		t.Errorf("%d credentials are stored after refused creates, want 1", count)
	}

	// Another organization's caller gets nothing of the credential.
	r.want(t, http.StatusNotFound, r.stranger, http.MethodGet, path, nil)
	r.want(t, http.StatusNotFound, r.stranger, http.MethodPatch, path, change(object{"token": wrongToken}))
	r.want(t, http.StatusForbidden, r.reader, http.MethodPatch, path, change(object{"token": wrongToken}))
	if r.answers < 40 {
		t.Errorf("only %d answers were searched for the secret values", r.answers)
	}
}

// The type itself says how many credentials use it, which its delete and a change of its inputs depend on.
func TestCustomCredentials_AreCountedOnTheirType(t *testing.T) {
	r := &recorder{typesFixture: newTypesFixture(t)}
	typeID, typePath := r.newType(t, everyField("Counted"))
	r.newType(t, everyField("Unused"))
	for _, name := range []string{"one", "two"} {
		r.want(t, http.StatusCreated, r.manager, http.MethodPost, r.credentialsPath(), customDocument(name, typeID, object{"address": "a", "token": firstToken}))
	}
	type counted struct {
		Attributes struct {
			Name  string `json:"name"`
			Count *int   `json:"credential-count"`
		} `json:"attributes"`
	}
	if got := decoded[counted](t, r.want(t, http.StatusOK, r.reader, http.MethodGet, typePath, nil)).Attributes.Count; got == nil || *got != 2 {
		t.Errorf("the type counts %v credentials, want 2", got)
	}
	for _, listed := range decoded[[]counted](t, r.want(t, http.StatusOK, r.reader, http.MethodGet, r.typesPath(), nil)) {
		want := map[string]int{"Counted": 2, "Unused": 0}[listed.Attributes.Name]
		if listed.Attributes.Count == nil || *listed.Attributes.Count != want {
			t.Errorf("%s counts %v credentials in the list, want %d", listed.Attributes.Name, listed.Attributes.Count, want)
		}
	}
}
