// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package jsonapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
)

// Nullable is a request attribute that tells an absent key, a JSON null and a value apart. A plain
// *T cannot: encoding/json leaves it nil for an absent key and for null alike. An attribute whose
// null means "clear back to inheriting" while an absent key means "leave it" binds through this
// (#1069, D2: a workspace's terraform-version and an organization's default-terraform-version).
//
// The zero value is an absent key. Present is set when the key was in the document; Null when its
// value was null, in which case Value is the zero value.
type Nullable[T any] struct {
	Present bool
	Null    bool
	Value   T
}

// UnmarshalJSON records that the key was present and whether it was null. encoding/json calls it
// for a null too, because Nullable is a struct and not a pointer. Repeated keys overwrite any
// earlier state so the final value wins, including transitions between null and a value.
func (n *Nullable[T]) UnmarshalJSON(data []byte) error {
	n.Present = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		n.Null = true
		var zero T
		n.Value = zero
		return nil
	}
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	n.Null = false
	n.Value = value
	return nil
}

// NullableElem reports the type a Nullable carries, so the OpenAPI document describes the member
// as that type, nullable, rather than as an opaque value.
func (Nullable[T]) NullableElem() reflect.Type { return reflect.TypeFor[T]() }

// Pointer is the attribute as code that takes a *T reads it: nil when the key is absent, and a
// pointer to the zero value for a null. A reference that "" clears is cleared by null through it.
func (n Nullable[T]) Pointer() *T {
	if !n.Present {
		return nil
	}
	return &n.Value
}

// NotNull is a Nullable whose null the handler refuses with WriteNullRefused, because the member
// cannot be empty. The OpenAPI document describes it as not nullable.
type NotNull[T any] struct{ Nullable[T] }

// RefusesNull marks the type for the OpenAPI document.
func (NotNull[T]) RefusesNull() {}

// RelationshipUpdate is a to-one relationship in an update: absent leaves the reference, null data
// or an empty id clears it.
type RelationshipUpdate struct {
	Data Nullable[ResourceID] `json:"data"`
}

// Clears reports that the update takes the reference away.
func (r RelationshipUpdate) Clears() bool { return r.Data.Present && r.Data.Value.ID == "" }

// Names reports that the update names an object, whose id is Data.Value.ID.
func (r RelationshipUpdate) Names() bool { return r.Data.Value.ID != "" }

// FixedRelationshipUpdate is a RelationshipUpdate whose reference cannot be empty: null is refused.
type FixedRelationshipUpdate struct {
	Data NotNull[ResourceID] `json:"data"`
}

// WriteNullRefused answers a null sent for a member that cannot be empty, naming the member and
// why.
func WriteNullRefused(c *gin.Context, member, reason string) {
	WriteError(c, http.StatusBadRequest, TitleBadRequest, member+" cannot be null: "+reason)
}
