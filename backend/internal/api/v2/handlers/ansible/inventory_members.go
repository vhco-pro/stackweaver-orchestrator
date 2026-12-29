// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// memberNames is a set of JSON member names.
type memberNames map[string]bool

// inventoryAttributeNames and inventoryRelationshipNames are what an inventory document may hold: what
// a create or an update reads, and what a response answers, so a client can send back what it read. A
// member only the API sets is left unread.
var (
	inventoryAttributeNames = jsonMemberNames(
		reflect.TypeOf(CreateInventoryRequest{}.Data.Attributes), reflect.TypeOf(UpdateInventoryRequest{}.Data.Attributes),
		reflect.TypeFor[InventoryAttributes]())
	inventoryRelationshipNames = jsonMemberNames(
		reflect.TypeOf(CreateInventoryRequest{}.Data.Relationships), reflect.TypeOf(UpdateInventoryRequest{}.Data.Relationships),
		reflect.TypeFor[InventoryRelationships]())
)

// inventoryConnectionID is the response attribute that names the connection. A request names it with the
// relationship, so the attribute alone would be dropped.
const (
	inventoryConnectionID           = "vcs-connection-id"
	inventoryConnectionRelationship = "vcs-connection"
)

func jsonMemberNames(types ...reflect.Type) memberNames {
	names := memberNames{}
	for _, t := range types {
		for _, field := range reflect.VisibleFields(t) {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name != "" && name != "-" {
				names[name] = true
			}
		}
	}
	return names
}

// inventoryWrite is a create or an update of an inventory.
type inventoryWrite interface {
	// connectionID is the id of the VCS connection the write uses, and empty when it names none.
	connectionID() string
}

func (r *CreateInventoryRequest) connectionID() string {
	if data := r.Data.Relationships.VCSConnection.Data; data != nil {
		return data.ID
	}
	return ""
}

func (r *UpdateInventoryRequest) connectionID() string {
	return r.Data.Relationships.VCSConnection.Data.Value.ID
}

// bindInventory reads the request into req, a create or an update of an inventory, and refuses a
// document with a member the resource does not have (#1459): dropping a misspelt name would store an
// inventory without what its sender set. It answers a refusal and returns false.
func bindInventory(c *gin.Context, req inventoryWrite) bool {
	raw, err := c.GetRawData()
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return false
	}
	bindErr := binding.JSON.BindBody(raw, req)
	refused, err := refusedInventoryMembers(raw, bindErr != nil || req.connectionID() != "")
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, err.Error())
		return false
	}
	if len(refused) > 0 {
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Unprocessable Entity", refused...)
		return false
	}
	if bindErr != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, jsonapi.TitleBadRequest, bindErr.Error())
		return false
	}
	return true
}

// refusedInventoryMembers is one error for each member of data.attributes and data.relationships an
// inventory does not have, and for a connection named by its read-only id alone: namesConnection is whether
// the write that raw was read into uses one. It returns an error for a body that is not exactly one
// document: the decoder of the write reads the first value and ignores what comes after it, so such a body
// would pass unchecked.
func refusedInventoryMembers(raw []byte, namesConnection bool) ([]jsonapi.PointedDetail, error) {
	var doc struct {
		Data struct {
			Attributes    map[string]json.RawMessage `json:"attributes"`
			Relationships map[string]json.RawMessage `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("reading the document: %w", err)
	}
	var refused []jsonapi.PointedDetail
	refuse := func(where, name, detail string) {
		refused = append(refused, jsonapi.PointedDetail{Pointer: "/data/" + where + "/" + pointerToken(name), Detail: detail})
	}
	for _, name := range sortedKeys(doc.Data.Attributes) {
		if !inventoryAttributeNames[name] {
			refuse("attributes", name, unknownMemberDetail(name, "an attribute", inventoryAttributeNames))
			continue
		}
		if name == inventoryConnectionID && !namesConnection && string(doc.Data.Attributes[name]) != "null" {
			refuse("attributes", name, fmt.Sprintf("%s is read-only. Use the relationship %s to name the VCS connection.", name, inventoryConnectionRelationship))
		}
	}
	for _, name := range sortedKeys(doc.Data.Relationships) {
		if !inventoryRelationshipNames[name] {
			refuse("relationships", name, unknownMemberDetail(name, "a relationship", inventoryRelationshipNames))
		}
	}
	return refused, nil
}

func unknownMemberDetail(name, kind string, known memberNames) string {
	detail := fmt.Sprintf("%s is not %s of an inventory.", name, kind)
	if kebab := strings.ReplaceAll(strings.ToLower(name), "_", "-"); known[kebab] {
		detail += fmt.Sprintf(" Use %s.", kebab)
	}
	return detail
}

// pointerToken escapes a member name for a JSON pointer (RFC 6901).
func pointerToken(name string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
}
