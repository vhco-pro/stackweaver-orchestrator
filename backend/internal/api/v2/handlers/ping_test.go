// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// The Terraform CLI's `cloud` block refuses a host whose TFP-API-Version is below 2.5 ("The
// 'cloud' option is not supported with this version of Terraform Enterprise"), so the CLI-driven
// run workflow the docs describe needs at least 2.5. Import blocks (2.6) and minimal refresh are
// later features the CLI gates on higher versions, which the API does not claim.
func TestPing_AdvertisesTheAPIVersionTheCloudBlockNeeds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v2/ping", Ping)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v2/ping", nil))
	if got := w.Header().Get("TFP-API-Version"); got != "2.5" {
		t.Errorf("TFP-API-Version = %q, want 2.5", got)
	}
	got := w.Header().Get("X-TFE-Version")
	if got != "202501-1" {
		t.Fatalf("X-TFE-Version = %q, want 202501-1", got)
	}
	// Both cloud clients skip the first character and parse the release before the hyphen.
	release, _, _ := strings.Cut(got[1:], "-")
	version, err := strconv.Atoi(release)
	if err != nil || version >= 202302 {
		t.Fatalf("parsing X-TFE-Version as the cloud clients do: got %d (%v), want below 202302", version, err)
	}
}
