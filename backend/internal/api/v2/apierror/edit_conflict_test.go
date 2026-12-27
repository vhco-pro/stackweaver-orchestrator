// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package apierror

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/repository"
)

func TestEditConflict_GoTFEReportsRejectedRequest(t *testing.T) {
	var patches atomic.Int32
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PATCH("/api/v2/workspaces/:id", func(c *gin.Context) {
		patches.Add(1)
		StateMutationConflict(c, repository.ErrEditConflict)
	})
	router.GET("/api/v2/ping", func(c *gin.Context) { c.Status(http.StatusOK) })
	server := httptest.NewServer(router)
	defer server.Close()
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: "test", HTTPClient: server.Client(), RetryServerErrors: true})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := client.Workspaces.UpdateByID(t.Context(), "ws-conflict", tfe.WorkspaceUpdateOptions{Description: tfe.String("an edit")})
	if ws != nil || err == nil || !strings.Contains(err.Error(), "This request saved no changes.") {
		t.Errorf("go-tfe update = %v, %v, want the rejected request detail", ws, err)
	}
	if got := patches.Load(); got != 1 {
		t.Errorf("go-tfe issued %d PATCH requests, want 1", got)
	}
}
