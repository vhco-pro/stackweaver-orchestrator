// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The credential types of an organization (#991), read and changed through the API's own router, so that
// the organization wall and the permission checks are the ones a caller meets.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestCredentialTypes

//go:build integration

package ansible_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/datatypes"
)

// typesFixture is a callback fixture's organization with callers who may read its Ansible resources,
// manage them or do neither, and a second organization with an owner of its own.
type typesFixture struct {
	*callbackFixture
	neighbour *models.Organization
	// The tokens of a member who may read, one who may manage and one who may do neither, of the second
	// organization's manager, and of that organization itself.
	reader, manager, member, stranger, foreignToken string
}

func newTypesFixture(t *testing.T) *typesFixture {
	t.Helper()
	f := &typesFixture{callbackFixture: newCallbackFixture(t)}
	sfx := uuid.NewString()[:8]
	f.neighbour = &models.Organization{ID: uuid.New(), Name: "types-neighbour-" + sfx}
	t.Cleanup(func() {
		f.db.Where("name = ?", f.neighbour.Name).Delete(&models.ReservedOrganizationName{})
		f.db.Where("id = ?", f.neighbour.ID).Delete(&models.Organization{})
	})
	f.create(t, f.neighbour)
	f.reader = f.userWith(t, f.org.ID, models.TeamOrganizationAccess{ReadAnsible: true})
	f.manager = f.userWith(t, f.org.ID, models.TeamOrganizationAccess{ManageAnsible: true})
	f.member = f.userWith(t, f.org.ID, models.TeamOrganizationAccess{})
	f.stranger = f.userWith(t, f.neighbour.ID, models.TeamOrganizationAccess{ManageAnsible: true})
	var owner models.User
	if err := f.db.Joins("JOIN organization_members m ON m.user_id = users.id").Where("m.organization_id = ?", f.neighbour.ID).First(&owner).Error; err != nil {
		t.Fatalf("reading the second organization's member: %v", err)
	}
	_, token, err := f.keys.CreateAPIKey(owner.ID, "types-foreign", []string{"org:" + f.neighbour.ID.String() + ":admin"}, nil)
	if err != nil {
		t.Fatalf("minting the second organization's token: %v", err)
	}
	f.foreignToken = token
	return f
}

// userWith seeds a member of the organization whose one team has the given access, and returns a user
// token of theirs.
func (f *typesFixture) userWith(t *testing.T, orgID uuid.UUID, access models.TeamOrganizationAccess) string {
	t.Helper()
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "types-" + sfx, Email: "types-" + sfx + "@test.local"}
	team := &models.Team{ID: uuid.New(), OrganizationID: orgID, Name: "types-" + sfx}
	access.ID, access.TeamID = uuid.New(), team.ID
	t.Cleanup(func() {
		f.db.Where("user_id = ?", user.ID).Delete(&models.APIKey{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamMember{})
		f.db.Where("team_id = ?", team.ID).Delete(&models.TeamOrganizationAccess{})
		f.db.Where("id = ?", team.ID).Delete(&models.Team{})
		f.db.Where("user_id = ?", user.ID).Delete(&models.OrganizationMember{})
		f.db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	f.create(t, user, team, &access,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgID, UserID: user.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID})
	_, token, err := f.keys.CreateUserTokenWithScopes(user.ID, "types-"+sfx, nil, nil)
	if err != nil {
		t.Fatalf("minting a user token: %v", err)
	}
	return token
}

// send makes the request with the token, and returns the status and the body. document may be nil.
func (f *typesFixture) send(t *testing.T, token, method, path string, document any) (int, string) {
	t.Helper()
	var body strings.Builder
	if document != nil {
		if err := json.NewEncoder(&body).Encode(document); err != nil {
			t.Fatalf("encoding the document: %v", err)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body.String()))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// want is send for a request whose status is known.
func (f *typesFixture) want(t *testing.T, status int, token, method, path string, document any) string {
	t.Helper()
	got, body := f.send(t, token, method, path, document)
	if got != status {
		t.Fatalf("%s %s: %d %s, want %d", method, path, got, body, status)
	}
	return body
}

func (f *typesFixture) typesPath() string {
	return "/api/v2/organizations/" + f.org.Name + "/ansible/credential-types"
}

type object = map[string]any

// typeDocument is a request document of a credential type.
func typeDocument(attributes object) object {
	return object{"data": object{"type": "ansible-credential-types", "attributes": attributes}}
}

// monitoring returns the attributes of a type with an address and a secret token, set as environment
// variables.
func monitoring(name string) object {
	return object{
		"name":        name,
		"description": "The monitoring service",
		"inputs": object{
			"fields": []any{
				object{"id": "address", "label": "Address", "type": "string"},
				object{"id": "token", "label": "Token", "type": "string", "secret": true},
			},
			"required": []any{"address", "token"},
		},
		"injectors": object{"env": object{"MONITORING_ADDRESS": "{{ address }}", "MONITORING_KEY": "{{ token }}"}},
	}
}

type typeResource struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Inputs      map[string]any `json:"inputs"`
		Injectors   map[string]any `json:"injectors"`
	} `json:"attributes"`
	Relationships struct {
		Organization struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		} `json:"organization"`
	} `json:"relationships"`
}

// decoded reads the data member of a document.
func decoded[T any](t *testing.T, body string) T {
	t.Helper()
	var document struct {
		Data T `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &document); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return document.Data
}

// newType creates a credential type as the manager and returns its ID route.
func (f *typesFixture) newType(t *testing.T, attributes object) (id, path string) {
	t.Helper()
	id = decoded[typeResource](t, f.want(t, http.StatusCreated, f.manager, http.MethodPost, f.typesPath(), typeDocument(attributes))).ID
	return id, "/api/v2/ansible/credential-types/" + id
}

func TestCredentialTypes_ManagerCreatesReadsChangesAndDeletes(t *testing.T) {
	f := newTypesFixture(t)
	created := decoded[typeResource](t, f.want(t, http.StatusCreated, f.manager, http.MethodPost, f.typesPath(), typeDocument(monitoring("Monitoring"))))
	if created.Type != "ansible-credential-types" || created.Attributes.Name != "Monitoring" || created.Attributes.Description != "The monitoring service" ||
		created.Relationships.Organization.Data.ID != f.org.ID.String() {
		t.Errorf("created %+v", created)
	}
	path := "/api/v2/ansible/credential-types/" + created.ID

	f.want(t, http.StatusOK, f.manager, http.MethodPatch, path, typeDocument(object{
		"description": "Changed", "injectors": object{"extra_vars": object{"monitoring_token": "{{ token }}"}},
	}))
	read := decoded[typeResource](t, f.want(t, http.StatusOK, f.manager, http.MethodGet, path, nil))
	if read.Attributes.Name != "Monitoring" || read.Attributes.Description != "Changed" {
		t.Errorf("after a change of the description and the injectors: %+v", read.Attributes)
	}
	if fields, _ := read.Attributes.Inputs["fields"].([]any); len(fields) != 2 {
		t.Errorf("the change left the inputs %v", read.Attributes.Inputs)
	}
	if _, kept := read.Attributes.Injectors["env"]; kept || read.Attributes.Injectors["extra_vars"] == nil {
		t.Errorf("the change left the injectors %v", read.Attributes.Injectors)
	}

	f.want(t, http.StatusNoContent, f.manager, http.MethodDelete, path, nil)
	f.want(t, http.StatusNotFound, f.manager, http.MethodGet, path, nil)
	f.want(t, http.StatusNotFound, f.manager, http.MethodDelete, path, nil)
}

func TestCredentialTypes_ReaderListsAndReadsOnly(t *testing.T) {
	f := newTypesFixture(t)
	id, path := f.newType(t, monitoring("Monitoring"))
	f.newType(t, monitoring("Another"))

	list := decoded[[]typeResource](t, f.want(t, http.StatusOK, f.reader, http.MethodGet, f.typesPath(), nil))
	if len(list) != 2 || list[0].Attributes.Name != "Another" || list[1].ID != id {
		t.Errorf("the reader's list is %+v, want both types by name", list)
	}
	if page := decoded[[]typeResource](t, f.want(t, http.StatusOK, f.reader, http.MethodGet, f.typesPath()+"?page[size]=1&page[number]=2", nil)); len(page) != 1 || page[0].ID != id {
		t.Errorf("the second page of one is %+v", page)
	}
	f.want(t, http.StatusOK, f.reader, http.MethodGet, path, nil)

	f.want(t, http.StatusForbidden, f.reader, http.MethodPost, f.typesPath(), typeDocument(monitoring("Refused")))
	f.want(t, http.StatusForbidden, f.reader, http.MethodPatch, path, typeDocument(object{"name": "Refused"}))
	f.want(t, http.StatusForbidden, f.reader, http.MethodDelete, path, nil)

	for _, request := range []struct{ method, path string }{{http.MethodGet, f.typesPath()}, {http.MethodGet, path}, {http.MethodDelete, path}} {
		f.want(t, http.StatusForbidden, f.member, request.method, request.path, nil)
	}
	var left int64
	f.db.Model(&models.AnsibleCredentialType{}).Where("organization_id = ? AND name IN ?", f.org.ID, []string{"Monitoring", "Another"}).Count(&left)
	if left != 2 {
		t.Errorf("%d types are left after refused writes, want 2", left)
	}
}

// Another organization's types do not exist for a caller: its members, its token and its administrators
// get the answer of an ID and a name that name nothing.
func TestCredentialTypes_AnotherOrganizationIsMissing(t *testing.T) {
	f := newTypesFixture(t)
	_, path := f.newType(t, monitoring("Monitoring"))
	missing := "/api/v2/ansible/credential-types/" + uuid.NewString()
	for name, token := range map[string]string{"a member of another organization": f.stranger, "another organization's token": f.foreignToken} {
		for _, method := range []string{http.MethodGet, http.MethodPatch, http.MethodDelete} {
			var document any
			if method == http.MethodPatch {
				document = typeDocument(object{"name": "Taken"})
			}
			status, body := f.send(t, token, method, path, document)
			wantStatus, wantBody := f.send(t, token, method, missing, document)
			if status != http.StatusNotFound || status != wantStatus || body != wantBody {
				t.Errorf("%s: %s of the type answers %d %s; of a missing one %d %s, want the same 404", name, method, status, body, wantStatus, wantBody)
			}
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			status, body := f.send(t, token, method, f.typesPath(), typeDocument(monitoring("Planted")))
			if status != http.StatusNotFound || strings.Contains(body, "Monitoring") {
				t.Errorf("%s: %s of the collection answers %d %s, want 404", name, method, status, body)
			}
		}
	}
	var types []models.AnsibleCredentialType
	if err := f.db.Where("organization_id = ?", f.org.ID).Find(&types).Error; err != nil || len(types) != 1 || types[0].Name != "Monitoring" {
		t.Errorf("the organization's types are %+v (%v), want the one untouched", types, err)
	}
}

func TestCredentialTypes_RefusedDocuments(t *testing.T) {
	f := newTypesFixture(t)
	_, path := f.newType(t, monitoring("Monitoring"))
	f.newType(t, monitoring("Another"))
	with := func(key string, value any) object {
		document := monitoring("Refused")
		document[key] = value
		return typeDocument(document)
	}
	wrongType := typeDocument(monitoring("Refused"))
	wrongType["data"].(object)["type"] = "ansible-credentials"
	related := typeDocument(monitoring("Refused"))
	related["data"].(object)["relationships"] = object{"project": object{"data": nil}}
	for _, tt := range []struct {
		name, method, path string
		document           object
		status             int
		names              string
	}{
		{"another type", http.MethodPost, f.typesPath(), wrongType, http.StatusBadRequest, "ansible-credential-types"},
		{"no document", http.MethodPost, f.typesPath(), object{"name": "Refused"}, http.StatusBadRequest, "data"},
		{"an unknown attribute", http.MethodPost, f.typesPath(), with("kind", "cloud"), http.StatusUnprocessableEntity, "kind"},
		{"an unknown attribute of a change", http.MethodPatch, path, typeDocument(object{"kind": "cloud"}), http.StatusUnprocessableEntity, "kind"},
		{"a relationship", http.MethodPost, f.typesPath(), related, http.StatusUnprocessableEntity, "relationships"},
		{"no name", http.MethodPost, f.typesPath(), with("name", ""), http.StatusUnprocessableEntity, "name"},
		{"a blank name", http.MethodPatch, path, typeDocument(object{"name": "  "}), http.StatusUnprocessableEntity, "name"},
		{"a taken name", http.MethodPost, f.typesPath(), with("name", "Monitoring"), http.StatusConflict, "name"},
		{"a change to a taken name", http.MethodPatch, path, typeDocument(object{"name": "Another"}), http.StatusConflict, "name"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, body := f.send(t, f.manager, tt.method, tt.path, tt.document)
			if status != tt.status || !strings.Contains(body, tt.names) {
				t.Errorf("%d %s, want %d naming %q", status, body, tt.status, tt.names)
			}
		})
	}
	// Two organizations may use the same name.
	if err := f.db.Create(&models.AnsibleCredentialType{OrganizationID: f.neighbour.ID, Name: "Monitoring", Inputs: datatypes.JSON("{}"), Injectors: datatypes.JSON("{}")}).Error; err != nil {
		t.Errorf("a second organization's type of the same name: %v", err)
	}
}

// AWX's documented examples are stored and answered unchanged, with whitespace and all.
func TestCredentialTypes_AWXExamples(t *testing.T) {
	f := newTypesFixture(t)
	for _, name := range []string{"environment", "extra_vars", "single_file", "multiple_files"} {
		documents := object{"name": name}
		for _, document := range []string{"inputs", "injectors"} {
			content, err := os.ReadFile("../../../../../../core/services/ansible/testdata/awx-credential-types/" + name + "." + document + ".json")
			if err != nil {
				t.Fatalf("reading AWX's example: %v", err)
			}
			documents[document] = json.RawMessage(content)
		}
		_, path := f.newType(t, documents)
		read := decoded[typeResource](t, f.want(t, http.StatusOK, f.reader, http.MethodGet, path, nil))
		for document, got := range map[string]map[string]any{"inputs": read.Attributes.Inputs, "injectors": read.Attributes.Injectors} {
			var want map[string]any
			if err := json.Unmarshal(documents[document].(json.RawMessage), &want); err != nil {
				t.Fatalf("decoding AWX's example: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the %s of %s are answered as %v, want %v", document, name, got, want)
			}
		}
	}
}

// A refused document answers 422 at the member, and neither a refused create nor a refused change stores
// anything. The table of refusals is that of CheckCredentialType in core.
func TestCredentialTypes_RefusalsNameTheMember(t *testing.T) {
	f := newTypesFixture(t)
	_, path := f.newType(t, monitoring("Monitoring"))
	stored := f.want(t, http.StatusOK, f.reader, http.MethodGet, path, nil)
	for _, tt := range []struct {
		name            string
		attributes      object
		pointer, member string
	}{
		{"a platform variable", object{"injectors": object{"env": object{"ANSIBLE_CONFIG": "x"}}}, "/data/attributes/injectors/env/ANSIBLE_CONFIG", "ANSIBLE_CONFIG"},
		{"a templated name", object{"injectors": object{"extra_vars": object{"a{{ b }}": "x"}}}, "/data/attributes/injectors/extra_vars/a{{ b }}", "a{{ b }}"},
		{"both forms of a file", object{"injectors": object{"file": object{"template": "x", "template.a": "x"}}}, "/data/attributes/injectors/file", "template"},
		{"a secret with a default", object{"inputs": object{"fields": []any{object{"id": "a", "label": "A", "secret": true, "default": "typed-secret"}}}}, "/data/attributes/inputs/fields/0/default", "default"},
		{"null inputs", object{"inputs": nil}, "/data/attributes/inputs", "inputs"},
		{"documents over the limit", object{"injectors": object{"env": object{"A": strings.Repeat("x", 64<<10)}}}, "/data/attributes/injectors", "64 KiB"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			create := object{"name": "Refused"}
			maps.Copy(create, tt.attributes)
			for method, request := range map[string]struct {
				path       string
				attributes object
			}{http.MethodPost: {f.typesPath(), create}, http.MethodPatch: {path, tt.attributes}} {
				body := f.want(t, http.StatusUnprocessableEntity, f.manager, method, request.path, typeDocument(request.attributes))
				var answer struct {
					Errors []struct {
						Detail string
						Source struct{ Pointer string }
					}
				}
				if err := json.Unmarshal([]byte(body), &answer); err != nil || len(answer.Errors) != 1 {
					t.Fatalf("%s: %s", method, body)
				}
				if answer.Errors[0].Source.Pointer != tt.pointer || !strings.Contains(answer.Errors[0].Detail, tt.member) || strings.Contains(body, "typed-secret") {
					t.Errorf("%s: %s, want %s naming %q", method, body, tt.pointer, tt.member)
				}
			}
		})
	}
	if after := f.want(t, http.StatusOK, f.reader, http.MethodGet, path, nil); after != stored {
		t.Errorf("after refused changes the type is %s, want %s", after, stored)
	}
	if list := decoded[[]typeResource](t, f.want(t, http.StatusOK, f.reader, http.MethodGet, f.typesPath(), nil)); len(list) != 1 {
		t.Errorf("%d types after refused creates, want 1", len(list))
	}
}
