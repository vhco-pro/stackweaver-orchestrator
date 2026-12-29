// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/services/oidc"
)

// The discovery document names every claim a token can carry.
func TestOpenIDConfiguration_ListsEveryClaim(t *testing.T) {
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/openid-configuration", nil)
	(&OIDCWellKnownHandler{issuerURL: "https://stackweaver.example.com"}).OpenIDConfiguration(c)
	var doc struct {
		Claims []string `json:"claims_supported"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, field := range reflect.VisibleFields(reflect.TypeFor[oidc.TokenClaims]()) {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		want = append(want, name)
	}
	slices.Sort(want)
	got := slices.Sorted(slices.Values(doc.Claims))
	if !slices.Equal(got, want) {
		t.Errorf("claims_supported = %v, want %v", got, want)
	}
}
