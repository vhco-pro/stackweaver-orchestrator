// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"reflect"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/openapi"
	"github.com/stretchr/testify/require"
)

func TestAdminOrganizationUpdateRequestSchema(t *testing.T) {
	schema := openapi.SchemaForType(reflect.TypeFor[AdminOrganizationUpdateRequest]())
	attrs := schema.Properties["data"].Properties["attributes"]
	require.NotNil(t, attrs)
	require.False(t, attrs.Opaque, "the request must describe all accepted settings")

	for _, field := range []struct {
		name, kind string
		nullable   bool
	}{
		{"registry-storage-limit", "integer", true},
		{"cache-size-limit", "integer", false},
		{"hosted-max-concurrent-jobs", "integer", true},
		{"hosted-placement-group", "string", false},
	} {
		t.Run(field.name, func(t *testing.T) {
			property := attrs.Properties[field.name]
			require.NotNil(t, property)
			require.Equal(t, field.kind, property.Type)
			require.Equal(t, field.nullable, property.Nullable)
		})
	}
}
