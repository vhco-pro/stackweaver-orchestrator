// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package jsonapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
)

// UnknownMembers holds the members of a request document that its endpoint does not read. Take it with
// ReadUnknownMembers before the document is bound, and refuse it with Refuse after.
type UnknownMembers struct{ pointer string }

// ReadUnknownMembers reads the request body, leaves it to be bound, and looks in it for a member that is
// neither data, one of type, id and attributes in it, nor one of the named attributes. A body that is not
// such a document has none: binding it says what is wrong. It writes the answer and returns false when the
// body cannot be read.
func ReadUnknownMembers(c *gin.Context, attributes ...string) (UnknownMembers, bool) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		if isTooLarge(err) {
			WriteBodyTooLarge(c)
		} else {
			WriteError(c, http.StatusBadRequest, TitleBadRequest, "The request body could not be read")
		}
		return UnknownMembers{}, false
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	return UnknownMembers{pointer: firstUnknown(body, attributes)}, true
}

func firstUnknown(body []byte, attributes []string) string {
	var document, data, values map[string]json.RawMessage
	unknown := func(members map[string]json.RawMessage, prefix string, known ...string) string {
		var names []string
		for name := range members {
			if !slices.Contains(known, name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return ""
		}
		return prefix + strings.NewReplacer("~", "~0", "/", "~1").Replace(slices.Min(names))
	}
	if json.Unmarshal(body, &document) != nil {
		return ""
	}
	if pointer := unknown(document, "/", "data", "jsonapi"); pointer != "" {
		return pointer
	}
	if json.Unmarshal(document["data"], &data) != nil {
		return ""
	}
	if pointer := unknown(data, "/data/", "type", "id", "attributes"); pointer != "" {
		return pointer
	}
	if json.Unmarshal(data["attributes"], &values) != nil {
		return ""
	}
	return unknown(values, "/data/attributes/", attributes...)
}

// Refuse answers 422 at the first unknown member and returns true, or returns false when there is none.
func (u UnknownMembers) Refuse(c *gin.Context) bool {
	if u.pointer == "" {
		return false
	}
	detail := fmt.Sprintf("%s is not a member this endpoint reads", u.pointer)
	c.JSON(http.StatusUnprocessableEntity, ErrorDocument{Errors: []Error{{
		Status: "422", Title: "Unprocessable Entity", Detail: &detail, Source: &ErrorSource{Pointer: u.pointer},
	}}})
	return true
}
