// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
)

// UnsupportedAutoDestroyOptions are the TFE automatic destruction attributes that Stackweaver
// does not support on workspaces or projects. A request that sends either attribute with any
// value other than null is refused with 422 rather than silently dropped; null and an absent
// attribute are accepted because the stock tfe provider can send them.
type UnsupportedAutoDestroyOptions struct {
	AutoDestroyAt               jsonapi.Nullable[json.RawMessage] `json:"auto-destroy-at,omitempty" doc:"Not supported; omitted or null is accepted, any other value is refused with 422."`
	AutoDestroyActivityDuration jsonapi.Nullable[json.RawMessage] `json:"auto-destroy-activity-duration,omitempty" doc:"Not supported; omitted or null is accepted, any other value is refused with 422."`
}

// unsupportedAutoDestroyErrors returns one pointed error per automatic destruction attribute
// present with a non-null value, or nil when none is set.
func (o UnsupportedAutoDestroyOptions) unsupportedAutoDestroyErrors() []jsonapi.PointedDetail {
	var details []jsonapi.PointedDetail
	for _, opt := range []struct {
		attr jsonapi.Nullable[json.RawMessage]
		name string
	}{
		{o.AutoDestroyAt, "auto-destroy-at"},
		{o.AutoDestroyActivityDuration, "auto-destroy-activity-duration"},
	} {
		if opt.attr.Present && !opt.attr.Null {
			details = append(details, jsonapi.PointedDetail{
				Pointer: "/data/attributes/" + opt.name,
				Detail:  opt.name + " cannot be set because automatic destruction of a workspace is not supported.",
			})
		}
	}
	return details
}

// RefuseAutoDestroy writes a 422 JSON:API error for each non-null automatic destruction attribute
// and reports whether the request was refused.
func (o UnsupportedAutoDestroyOptions) RefuseAutoDestroy(c *gin.Context) bool {
	details := o.unsupportedAutoDestroyErrors()
	if len(details) == 0 {
		return false
	}
	jsonapi.WritePointedErrors(c, http.StatusUnprocessableEntity, "Invalid Attribute", details...)
	return true
}
