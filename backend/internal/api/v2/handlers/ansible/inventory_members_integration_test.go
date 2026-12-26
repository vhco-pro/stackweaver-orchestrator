// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The names of an inventory's VCS members (#1459): kebab-case in requests and responses, and a name
// the API does not know is refused instead of dropped.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestInventoryMembers

//go:build integration

package ansible

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

// refusedMember is the one error of a refused document.
type refusedMember struct {
	Detail string `json:"detail"`
	Source struct {
		Pointer string `json:"pointer"`
	} `json:"source"`
}

func readRefusedMember(t *testing.T, body []byte) refusedMember {
	t.Helper()
	var doc struct {
		Errors []refusedMember `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Errors) != 1 {
		t.Fatalf("the answer holds %d errors (%v): %s", len(doc.Errors), err, body)
	}
	return doc.Errors[0]
}

func TestInventoryMembers_VCSNamesAreKebabCase(t *testing.T) {
	f := setupSyncEntry(t)
	// The connection holds a stored credential; without this the first sync is refused on f.open.
	if err := f.db.Model(&models.Organization{}).Where("id = ?", f.orgID).Update("allow_stored_vcs_credentials_on_agent_pools", true).Error; err != nil {
		t.Fatal(err)
	}
	code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories",
		neighbourDocument(t, "ansible-inventories", map[string]any{
			"name": "syncentry-members-" + uuid.NewString()[:6], "inventory-type": "vcs",
			"vcs-repository": "acme/inventory", "vcs-branch": "main", "inventory-path": "hosts.yml", "identity-binding-id": f.onOpen.ID.String(),
		}, map[string]string{"vcs-connection": f.gitlab.ID.String(), "project": f.projectID.String()}, nil))
	id := createdResource(t, code, body).ID

	var stored models.AnsibleInventory
	if err := f.db.First(&stored, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	if stored.VCSConnectionID == nil || *stored.VCSConnectionID != f.gitlab.ID || stored.VCSRepository != "acme/inventory" ||
		stored.VCSBranch != "main" || stored.InventoryPath != "hosts.yml" {
		t.Errorf("stored connection %v, repository %q, branch %q, path %q", stored.VCSConnectionID, stored.VCSRepository, stored.VCSBranch, stored.InventoryPath)
	}
	var syncs int64
	if err := f.db.Model(&models.WorkItem{}).Where("inventory_id = ? AND kind = ?", id, models.WorkItemInventoryFileSync).Count(&syncs).Error; err != nil {
		t.Fatal(err)
	}
	if syncs != 1 {
		t.Errorf("the create requested %d file syncs, want 1", syncs)
	}

	read := func(t *testing.T, body []byte, repository, branch, path string) {
		t.Helper()
		for name, want := range map[string]string{
			"vcs-connection-id": f.gitlab.ID.String(), "vcs-repository": repository, "vcs-branch": branch, "inventory-path": path,
		} {
			if got := inventoryAttr(t, body, name); got != want {
				t.Errorf("%s = %#v, want %q", name, got, want)
			}
		}
		var doc struct {
			Data struct {
				Attributes    map[string]any `json:"attributes"`
				Relationships map[string]struct {
					Data *struct{ ID string } `json:"data"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if rel := doc.Data.Relationships["vcs-connection"]; rel.Data == nil || rel.Data.ID != f.gitlab.ID.String() {
			t.Errorf("relationship vcs-connection = %+v", rel.Data)
		}
		for name := range doc.Data.Attributes {
			if strings.Contains(name, "_") {
				t.Errorf("attribute %s is not kebab-case", name)
			}
		}
		if _, old := doc.Data.Relationships["vcs_connection"]; old {
			t.Error("the answer still has the relationship vcs_connection")
		}
	}
	read(t, body, "acme/inventory", "main", "hosts.yml")
	code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, neighbourDocument(t, "ansible-inventories",
		map[string]any{"vcs-repository": "acme/other", "vcs-branch": "dev", "inventory-path": "other.yml"},
		map[string]string{"vcs-connection": f.gitlab.ID.String()}, nil))
	assertStatus(t, "PATCH with the kebab-case names", code, body, http.StatusOK)
	read(t, body, "acme/other", "dev", "other.yml")
	code, body = f.call(t, http.MethodGet, "/api/v2/ansible/inventories/"+id, "")
	assertStatus(t, "GET", code, body, http.StatusOK)
	read(t, body, "acme/other", "dev", "other.yml")

	// What a GET answers can be sent back: the members only the API sets are left unread.
	var got struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	echo, err := json.Marshal(map[string]any{"data": map[string]any{
		"type": got.Data["type"], "id": got.Data["id"], "attributes": got.Data["attributes"], "relationships": got.Data["relationships"],
	}})
	if err != nil {
		t.Fatal(err)
	}
	code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, string(echo))
	assertStatus(t, "PATCH with what the GET answered", code, body, http.StatusOK)
	read(t, body, "acme/other", "dev", "other.yml")
}

func TestInventoryMembers_UnknownNameIsRefused(t *testing.T) {
	f := setupSyncEntry(t)
	cases := []struct {
		name          string
		attributes    map[string]any
		relationships map[string]string
		pointer       string
		says          string
	}{
		{"the old repository name", map[string]any{"vcs_repository": "acme/inventory"}, nil, "/data/attributes/vcs_repository", "Use vcs-repository"},
		{"the old branch name", map[string]any{"vcs_branch": "main"}, nil, "/data/attributes/vcs_branch", "Use vcs-branch"},
		{"the old path name", map[string]any{"inventory_path": "hosts.yml"}, nil, "/data/attributes/inventory_path", "Use inventory-path"},
		{"the old connection relationship", nil, map[string]string{"vcs_connection": f.gitlab.ID.String()}, "/data/relationships/vcs_connection", "Use vcs-connection"},
		{"a misspelt attribute", map[string]any{"vcs-repo": "acme/inventory"}, nil, "/data/attributes/vcs-repo", "vcs-repo is not"},
		{"a misspelt relationship", nil, map[string]string{"vcs-conection": f.gitlab.ID.String()}, "/data/relationships/vcs-conection", "vcs-conection is not"},
		{"a connection sent as an attribute", map[string]any{"vcs-connection-id": f.gitlab.ID.String()}, nil, "/data/attributes/vcs-connection-id", "Use the relationship vcs-connection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := "syncentry-unknown-" + uuid.NewString()[:6]
			attributes := map[string]any{"name": name, "inventory-type": "vcs"}
			relationships := map[string]string{"project": f.projectID.String()}
			for k, v := range tc.attributes {
				attributes[k] = v
			}
			for k, v := range tc.relationships {
				relationships[k] = v
			}
			refused := func(what string, code int, body []byte) {
				t.Helper()
				assertStatus(t, what, code, body, http.StatusUnprocessableEntity)
				if got := readRefusedMember(t, body); got.Source.Pointer != tc.pointer || !strings.Contains(got.Detail, tc.says) {
					t.Errorf("%s refused at %q with %q, want %q naming %q", what, got.Source.Pointer, got.Detail, tc.pointer, tc.says)
				}
			}
			code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories",
				neighbourDocument(t, "ansible-inventories", attributes, relationships, nil))
			refused("POST", code, body)
			var created int64
			if err := f.db.Model(&models.AnsibleInventory{}).Where("name = ?", name).Count(&created).Error; err != nil {
				t.Fatal(err)
			}
			if created != 0 {
				t.Error("a refused create stored an inventory")
			}

			patch := map[string]any{"description": "must not be stored"}
			for k, v := range tc.attributes {
				patch[k] = v
			}
			code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+f.inventoryID, neighbourDocument(t, "ansible-inventories", patch, tc.relationships, nil))
			refused("PATCH", code, body)
			var stored models.AnsibleInventory
			if err := f.db.First(&stored, "id = ?", f.inventoryID).Error; err != nil {
				t.Fatal(err)
			}
			if stored.Description == "must not be stored" {
				t.Error("a refused update stored its other attributes")
			}
		})
	}
	// Every name is refused at once, so a client corrects its request in one step.
	code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+f.inventoryID,
		neighbourDocument(t, "ansible-inventories", map[string]any{"vcs_repository": "a/b", "vcs_branch": "main"}, map[string]string{"vcs_connection": f.gitlab.ID.String()}, nil))
	assertStatus(t, "several unknown names", code, body, http.StatusUnprocessableEntity)
	var doc struct {
		Errors []refusedMember `json:"errors"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	var pointers []string
	for _, e := range doc.Errors {
		pointers = append(pointers, e.Source.Pointer)
	}
	if want := []string{"/data/attributes/vcs_branch", "/data/attributes/vcs_repository", "/data/relationships/vcs_connection"}; !slices.Equal(pointers, want) {
		t.Errorf("refused %v, want %v", pointers, want)
	}
}

// An inventory of every type takes back what its own GET answered, null members included, and changes
// nothing by it.
func TestInventoryMembers_OwnAnswerCanBeSentBack(t *testing.T) {
	f := setupSyncEntry(t)
	for _, typ := range []models.InventoryType{models.InventoryTypeStatic, models.InventoryTypeDynamic, models.InventoryTypeVCS, models.InventoryTypeConstructed} {
		t.Run(string(typ), func(t *testing.T) {
			attributes := map[string]any{"name": "syncentry-echo-" + uuid.NewString()[:6], "inventory-type": string(typ), "description": "kept", "identity-binding-id": nil}
			if typ == models.InventoryTypeConstructed {
				attributes["input-inventory-ids"] = []string{f.inventoryID}
			}
			code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories",
				neighbourDocument(t, "ansible-inventories", attributes, map[string]string{"project": f.projectID.String()}, nil))
			id := createdResource(t, code, body).ID
			read := func() map[string]any {
				t.Helper()
				code, body := f.call(t, http.MethodGet, "/api/v2/ansible/inventories/"+id, "")
				assertStatus(t, "GET", code, body, http.StatusOK)
				var doc map[string]any
				if err := json.Unmarshal(body, &doc); err != nil {
					t.Fatal(err)
				}
				return doc
			}
			before := read()
			if v, sent := before["data"].(map[string]any)["attributes"].(map[string]any)["identity-binding-id"]; !sent || v != nil {
				t.Fatalf("the GET answers identity-binding-id %v (%t), want null", v, sent)
			}
			echo, err := json.Marshal(before)
			if err != nil {
				t.Fatal(err)
			}
			code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id, string(echo))
			assertStatus(t, "PATCH with what the GET answered", code, body, http.StatusOK)
			after := read()
			for _, doc := range []map[string]any{before, after} {
				delete(doc["data"].(map[string]any)["attributes"].(map[string]any), "updated-at")
			}
			if !reflect.DeepEqual(before, after) {
				t.Errorf("the inventory changed:\n%v\n%v", before, after)
			}
		})
	}
}

// A document followed by anything else, or cut short, answers 400 and stores nothing, whatever members
// it holds.
func TestInventoryMembers_MalformedDocumentIsRefused(t *testing.T) {
	f := setupSyncEntry(t)
	name := "syncentry-malformed-" + uuid.NewString()[:6]
	whole := neighbourDocument(t, "ansible-inventories", map[string]any{"name": name, "description": name, "vcs_branch": "main"}, nil, nil)
	for what, raw := range map[string]string{
		"a second document": whole + whole, "trailing text": whole + " x", "a cut document": whole[:len(whole)-1], "an empty body": "",
		"attributes that are a list": `{"data":{"attributes":[]}}`,
	} {
		t.Run(what, func(t *testing.T) {
			code, body := f.call(t, http.MethodPost, "/api/v2/organizations/"+f.orgName+"/ansible/inventories", raw)
			assertStatus(t, "POST", code, body, http.StatusBadRequest)
			code, body = f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+f.inventoryID, raw)
			assertStatus(t, "PATCH", code, body, http.StatusBadRequest)
			var stored int64
			if err := f.db.Model(&models.AnsibleInventory{}).Where("name = ? OR description = ?", name, name).Count(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored != 0 {
				t.Error("a malformed document was stored")
			}
		})
	}
}

// vcs-connection-id is read-only: a document that names a connection with it and not with the
// relationship is refused, however the relationship is left empty. A null one names none.
func TestInventoryMembers_ConnectionIDNeedsTheRelationship(t *testing.T) {
	f := setupSyncEntry(t)
	document := func(name, relationships string, id any) string {
		connection, err := json.Marshal(id)
		if err != nil {
			t.Fatal(err)
		}
		return `{"data":{"type":"ansible-inventories","attributes":{"name":"` + name + `","inventory-type":"vcs","vcs-connection-id":` + string(connection) + `},"relationships":` + relationships + `}}`
	}
	for what, relationships := range map[string]string{
		"no relationship": `{}`, "an empty relationship": `{"vcs-connection":{}}`, "a null relationship": `{"vcs-connection":null}`,
		"null data": `{"vcs-connection":{"data":null}}`, "data without an id": `{"vcs-connection":{"data":{"type":"vcs-connections"}}}`,
		"an empty id":              `{"vcs-connection":{"data":{"type":"vcs-connections","id":""}}}`,
		"data repeated, null last": `{"vcs-connection":{"data":{"type":"vcs-connections","id":"` + f.gitlab.ID.String() + `"},"data":null}}`,
	} {
		t.Run(what, func(t *testing.T) {
			name := "syncentry-linkage-" + uuid.NewString()[:6]
			for method, path := range map[string]string{
				http.MethodPost: "/api/v2/organizations/" + f.orgName + "/ansible/inventories", http.MethodPatch: "/api/v2/ansible/inventories/" + f.inventoryID,
			} {
				code, body := f.call(t, method, path, document(name, relationships, f.gitlab.ID.String()))
				assertStatus(t, method, code, body, http.StatusUnprocessableEntity)
				if got := readRefusedMember(t, body); got.Source.Pointer != "/data/attributes/vcs-connection-id" {
					t.Errorf("%s refused at %q", method, got.Source.Pointer)
				}
			}
			var stored int64
			if err := f.db.Model(&models.AnsibleInventory{}).Where("name = ?", name).Count(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if stored != 0 {
				t.Error("a refused document was stored")
			}
		})
	}
	name := "renamed-" + uuid.NewString()[:6]
	code, body := f.call(t, http.MethodPatch, "/api/v2/ansible/inventories/"+f.inventoryID, document(name, `{}`, nil))
	assertStatus(t, "PATCH with a null vcs-connection-id", code, body, http.StatusOK)
}
