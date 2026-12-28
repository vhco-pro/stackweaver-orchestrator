// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type workspaceTagValueAttributes struct {
	Key            string `json:"key"`
	Value          string `json:"value"`
	WorkspaceCount int64  `json:"workspace-count"`
}

// ListTagValues lists effective tag pairs across the caller's readable fleet.
func (h *WorkspaceHandlerV2) ListTagValues(c *gin.Context) {
	scope, _, ok := h.workspaceFleetScope(c)
	if !ok {
		return
	}
	page, size := jsonapi.PageParams(c, 20, 100)
	var values []repository.WorkspaceTagValue
	var total int64
	err := h.readWorkspaceFleet(c.Request.Context(), func(tx *gorm.DB) error {
		var err error
		values, total, err = repository.NewTagBindingRepository(tx).WorkspaceTagValues(scope, c.Query("q"), size, jsonapi.Offset(page, size))
		return err
	})
	if err != nil {
		writeWorkspaceSearchError(c, err)
		return
	}
	data := make([]jsonapi.Resource[workspaceTagValueAttributes], 0, len(values))
	// PathEscape handles spaces and literal percent signs but leaves '=' unescaped.
	encode := func(value string) string { return strings.ReplaceAll(url.PathEscape(value), "=", "%3D") }
	for _, value := range values {
		data = append(data, jsonapi.Resource[workspaceTagValueAttributes]{
			ID:   encode(value.Key) + "=" + encode(value.Value),
			Type: "workspace-tag-values",
			Attributes: workspaceTagValueAttributes{
				Key: value.Key, Value: value.Value, WorkspaceCount: value.WorkspaceCount,
			},
		})
	}
	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewPaginationMeta(page, size, total))
}
