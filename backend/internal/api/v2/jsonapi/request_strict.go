// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package jsonapi

import (
	"bytes"
	"encoding/json"
	"errors"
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
// neither one a JSON:API resource document may have nor one of the named attributes. None of these endpoints
// reads a relationship, so a document that names one is refused too. Names match as binding
// matches them, whatever their case. A body that is not such a document has none: binding it says what is
// wrong. It writes the answer and returns false when the body cannot be read or holds more than one
// document, because binding reads only the first.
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

	decoder := json.NewDecoder(bytes.NewReader(body))
	var document json.RawMessage
	if decoder.Decode(&document) != nil {
		return UnknownMembers{}, true
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		WriteError(c, http.StatusBadRequest, TitleBadRequest, "The request body must hold one JSON document")
		return UnknownMembers{}, false
	}
	return UnknownMembers{pointer: firstUnknown(document, attributes)}, true
}

func firstUnknown(document json.RawMessage, attributes []string) string {
	return unknownMember(document, "/", []string{"data", "included", "jsonapi", "links", "meta"}, func(_ string, data json.RawMessage) string {
		return unknownMember(data, "/data/", []string{"attributes", "id", "lid", "links", "meta", "relationships", "type"}, func(name string, values json.RawMessage) string {
			if name == "relationships" {
				return unknownMember(values, "/data/relationships/", nil, nil)
			}
			return unknownMember(values, "/data/attributes/", attributes, nil)
		})
	})
}

// unknownMember returns the pointer of the first member of object that is not known, or what inside finds
// in the members that hold the next level: the first known one and relationships. It reads every occurrence of a
// repeated name, because binding does.
func unknownMember(object json.RawMessage, prefix string, known []string, inside func(string, json.RawMessage) string) string {
	decoder := json.NewDecoder(bytes.NewReader(object))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return ""
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || decoder.Decode(&value) != nil {
			return ""
		}
		i := slices.IndexFunc(known, func(k string) bool { return strings.EqualFold(k, name) })
		if i < 0 {
			return prefix + strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
		}
		if inside != nil && (i == 0 || known[i] == "relationships") {
			if pointer := inside(known[i], value); pointer != "" {
				return pointer
			}
		}
	}
	return ""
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
