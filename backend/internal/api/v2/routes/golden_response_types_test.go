// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"encoding"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	ginjson "github.com/gin-gonic/gin/codec/json"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
)

// responseTypeCodec sees the value passed to Gin's JSON renderer. It delegates the encoding
// so the harness still records the exact bytes that the client received.
type responseTypeCodec struct {
	ginjson.Core
	mu    sync.Mutex
	data  []byte
	value any
}

func observeResponseTypes(t *testing.T) *responseTypeCodec {
	t.Helper()
	original := ginjson.API
	codec := &responseTypeCodec{Core: original}
	ginjson.API = codec
	t.Cleanup(func() { ginjson.API = original })
	return codec
}

func (c *responseTypeCodec) Marshal(value any) ([]byte, error) {
	data, err := c.Core.Marshal(value)
	if err == nil {
		c.mu.Lock()
		c.data, c.value = data, value
		c.mu.Unlock()
	}
	return data, err
}

func (c *responseTypeCodec) take(body []byte) reflect.Value {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, value := c.data, c.value
	c.data, c.value = nil, nil
	if !bytes.Equal(data, body) {
		return reflect.Value{}
	}
	return reflect.ValueOf(value)
}

// responseNullTypes keeps only evidence the generator uses. It gets pagination
// directly from jsonapi.Pagination, so the recorded pagination types are redundant.
func responseNullTypes(t *testing.T, body any, value reflect.Value) *openapi.Schema {
	t.Helper()
	types := new(openapi.Schema)
	recordNullTypes(t, types, body, value, false)
	if meta := types.Properties["meta"]; meta != nil {
		delete(meta.Properties, "pagination")
		if !hasNullTypes(meta) {
			delete(types.Properties, "meta")
		}
	}
	if !hasNullTypes(types) {
		return nil
	}
	return types
}

// recordNullTypes adds type information for nulls in the encoded body. Walk the actual values
// through interfaces such as jsonapi.Document.Data and Resource.Relationships. Only nulls with
// a known Go type and their paths are retained.
func recordNullTypes(t *testing.T, dest *openapi.Schema, body any, value reflect.Value, quoted bool) {
	t.Helper()
	for value.IsValid() && value.Kind() == reflect.Interface {
		value = value.Elem()
	}
	if !value.IsValid() {
		return
	}
	if body == nil {
		base := value.Type()
		for base.Kind() == reflect.Pointer {
			base = base.Elem()
		}
		switch base {
		case reflect.TypeFor[ansible.LatestFailureJSON]():
			// MarshalJSON writes the failure itself, or null when there is no failure.
			base = reflect.TypeFor[ansible.ScheduleFailureJSON]()
		case reflect.TypeFor[time.Time]():
		default:
			if encodesResponseItself(reflect.Zero(base)) || encodesResponseItself(reflect.New(base)) {
				return
			}
		}
		typed := openapi.SchemaForType(base)
		if typed.Type == "" {
			return
		}
		if quoted && (typed.Type == "integer" || typed.Type == "number" || typed.Type == "boolean") {
			typed.Type = "string"
		}
		if dest.Type != "" && dest.Type != typed.Type {
			t.Fatalf("conflicting JSON types for recorded null: %s and %s", dest.Type, typed.Type)
		}
		if dest.Type == "" {
			// Keep any nested null types already seen in another element.
			for name, child := range dest.Properties {
				if typed.Properties == nil {
					typed.Properties = make(map[string]*openapi.Schema)
				}
				typed.Properties[name] = child
			}
			if dest.Items != nil {
				typed.Items = dest.Items
			}
			*dest = *typed
		}
		return
	}

	for value.Kind() == reflect.Pointer {
		if value.IsNil() || encodesResponseItself(value) {
			return
		}
		value = value.Elem()
	}
	if encodesResponseItself(value) {
		return
	}
	switch recorded := body.(type) {
	case map[string]any:
		if value.Kind() != reflect.Struct {
			return
		}
		recordNullFields(t, dest, recorded, value)
	case []any:
		if (value.Kind() != reflect.Slice && value.Kind() != reflect.Array) || len(recorded) != value.Len() {
			return
		}
		items := new(openapi.Schema)
		if dest.Items != nil {
			items = dest.Items
		}
		for i, item := range recorded {
			recordNullTypes(t, items, item, value.Index(i), false)
		}
		if hasNullTypes(items) {
			dest.Items = items
		}
	}
}

func recordNullFields(t *testing.T, dest *openapi.Schema, body map[string]any, value reflect.Value) {
	t.Helper()
	for i := range value.NumField() {
		field, fieldValue := value.Type().Field(i), value.Field(i)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if field.Anonymous && name == "" {
			embedded := reflect.Indirect(fieldValue)
			if embedded.IsValid() && embedded.Kind() == reflect.Struct && !encodesResponseItself(embedded) {
				recordNullFields(t, dest, body, embedded)
				continue
			}
		}
		if !field.IsExported() {
			continue
		}
		if name == "" {
			name = field.Name
		}
		recorded, ok := body[name]
		if !ok {
			continue
		}
		child := dest.Properties[name]
		if child == nil {
			child = new(openapi.Schema)
		}
		recordNullTypes(t, child, recorded, fieldValue, strings.Contains(","+options+",", ",string,"))
		if hasNullTypes(child) {
			if dest.Properties == nil {
				dest.Properties = make(map[string]*openapi.Schema)
			}
			dest.Properties[name] = child
		}
	}
}

func encodesResponseItself(value reflect.Value) bool {
	if !value.CanInterface() {
		return false
	}
	_, jsonMarshaler := value.Interface().(json.Marshaler)
	_, textMarshaler := value.Interface().(encoding.TextMarshaler)
	return jsonMarshaler || textMarshaler
}

func hasNullTypes(s *openapi.Schema) bool {
	return s.Type != "" || s.Items != nil || len(s.Properties) > 0
}

func TestRecordedResponseSkipsPaginationTypes(t *testing.T) {
	type response struct {
		Meta struct {
			Pagination struct {
				NextPage *int `json:"next-page"`
			} `json:"pagination"`
			Lag *int `json:"lag"`
		} `json:"meta"`
	}
	value := response{}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	types := responseNullTypes(t, body, reflect.ValueOf(value))
	if types == nil {
		t.Fatal("no types recorded, want the type of meta.lag")
	}
	meta := types.Properties["meta"]
	if meta == nil || meta.Properties["lag"] == nil {
		t.Fatalf("recorded types = %+v, want the type of meta.lag", types)
	}
	if meta.Properties["pagination"] != nil {
		t.Error("recorded types include meta.pagination")
	}
}

func TestRecordedScheduleFailureHasObjectType(t *testing.T) {
	value := ansible.ScheduleAttributes{LatestFailure: &ansible.LatestFailureJSON{}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	types := responseNullTypes(t, body, reflect.ValueOf(value))
	if types == nil || types.Properties["latest-failure"] == nil {
		t.Fatal("no type recorded for latest-failure")
	}
	failure := types.Properties["latest-failure"]
	createdAt := failure.Properties["created-at"]
	if failure.Type != "object" || createdAt == nil || createdAt.Type != "string" {
		t.Errorf("latest-failure schema = %+v, want the schedule failure object", failure)
	}
}
