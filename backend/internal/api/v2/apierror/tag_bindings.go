// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/models"
)

// maxTagLength is the length in characters of the key and value columns of models.TagBinding.
const maxTagLength = 255

// TagBindingsRefused answers 422 and returns true when a binding has an invalid key or value.
// The pointer names the tag bindings in the request document.
func TagBindingsRefused(c *gin.Context, bindings []models.TagBinding, pointer string) bool {
	for _, b := range bindings {
		var detail string
		switch {
		case strings.TrimSpace(b.Key) == "":
			detail = "Each tag must have a key."
		case strings.ContainsRune(b.Key, 0), strings.ContainsRune(b.Value, 0):
			detail = "A tag key or value cannot contain a null character."
		case utf8.RuneCountInString(b.Key) > maxTagLength:
			detail = fmt.Sprintf("A tag key can have at most %d characters.", maxTagLength)
		case utf8.RuneCountInString(b.Value) > maxTagLength:
			detail = fmt.Sprintf("The value of tag %q can have at most %d characters.", b.Key, maxTagLength)
		default:
			continue
		}
		jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Tag", jsonapi.PointedDetail{Detail: detail, Pointer: pointer})
		return true
	}
	return false
}
