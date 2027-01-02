// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package jsonapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestReadUnknownMembers(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
		detail     string
	}{
		{"known attributes", `{"data":{"type":"tokens","attributes":{"description":"ci"}}}`, http.StatusOK, ""},
		{"members every JSON:API document may carry", `{"jsonapi":{"version":"1.0"},"meta":{"trace":"1"},"links":{},"included":[],
			"data":{"type":"tokens","id":"1","meta":{},"links":{},"relationships":{},"attributes":{"description":"ci"}}}`, http.StatusOK, ""},
		{"a relationship, which no such endpoint reads", `{"data":{"relationships":{"project":{"data":null}},"attributes":{}}}`, http.StatusUnprocessableEntity, "/data/relationships/project"},
		{"another case, which the binder reads", `{"Data":{"Type":"tokens","Attributes":{"Description":"ci"}}}`, http.StatusOK, ""},
		{"an unread attribute", `{"data":{"attributes":{"description":"ci","scopes":[]}}}`, http.StatusUnprocessableEntity, "/data/attributes/scopes"},
		{"an unread attribute under another case", `{"DATA":{"ATTRIBUTES":{"scopes":[]}}}`, http.StatusUnprocessableEntity, "/data/attributes/scopes"},
		{"an unread attribute in a repeated member", `{"data":{"attributes":{"scopes":[]}},"data":{"attributes":{}}}`, http.StatusUnprocessableEntity, "/data/attributes/scopes"},
		{"an attribute outside attributes", `{"data":{"scopes":[]}}`, http.StatusUnprocessableEntity, "/data/scopes"},
		{"an unread attribute before trailing input", `{"data":{"attributes":{"scopes":[]}}} {}`, http.StatusBadRequest, "one JSON document"},
		{"trailing text", `{"data":{"attributes":{}}} x`, http.StatusBadRequest, "one JSON document"},
		{"trailing space", "{\"data\":{\"attributes\":{}}}\n ", http.StatusOK, ""},
		{"no document, which binding reports", `{"data":`, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(tc.body))
			unknown, ok := ReadUnknownMembers(c, "description")
			if ok && !unknown.Refuse(c) {
				if left, err := io.ReadAll(c.Request.Body); err != nil || string(left) != tc.body {
					t.Errorf("the body left to bind is %q (%v)", left, err)
				}
			}
			if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.detail) {
				t.Errorf("HTTP %d %s, want %d with %q", rec.Code, rec.Body, tc.want, tc.detail)
			}
		})
	}
}
