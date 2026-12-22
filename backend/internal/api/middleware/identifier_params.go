// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// identifierParam is what an identity provider identifier may hold: the characters a URL path
// segment carries without escaping. Zitadel's own identifiers are digits, or carry a prefix
// (V2_...), and an imported user may keep a custom one, such as an email address.
var identifierParam = regexp.MustCompile(`^[A-Za-z0-9._~$&+=:@-]{1,200}$`)

// IsIdentifier reports whether value is an identifier that stands as one path segment unescaped. A
// value made of dots alone is a relative segment, not an identifier.
func IsIdentifier(value string) bool {
	return identifierParam.MatchString(value) && strings.Trim(value, ".") != ""
}

// RequireIdentifierParams answers 400 to a request whose path parameters are not identifiers. The
// auth proxy places its path parameters in the paths of its own requests, so every route it is
// mounted on, present or future, only ever handles an identifier.
func RequireIdentifierParams() gin.HandlerFunc {
	return func(c *gin.Context) {
		for _, p := range c.Params {
			if !IsIdentifier(p.Value) {
				jsonapi.AbortError(c, http.StatusBadRequest, http.StatusText(http.StatusBadRequest), "invalid identifier in the request path")
				return
			}
		}
		c.Next()
	}
}
