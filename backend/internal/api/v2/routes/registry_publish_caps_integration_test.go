// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
)

// Both registry publish routes refuse a request that declares more than their limit before they
// read it, and pass one at the limit to the handler, on the production router.
func TestRegistryPublishBodyCaps(t *testing.T) {
	h := setupGoldenHarness(t)
	orgName, ok := firstCol(h.db, "organizations", "name")
	if !ok {
		t.Skip("no seeded organization")
	}
	base := "/api/v2/organizations/" + orgName
	for path, limit := range map[string]int64{
		base + "/registry/modules/no-such-module/aws/versions":                                         handlers.MaxModuleUploadBytes,
		base + "/registry-providers/private/" + orgName + "/no-such-provider/versions/1.0.0/platforms": handlers.MaxProviderUploadBytes,
	} {
		send := func(length int64) int {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader("--b--\r\n"))
			req.Header.Set("Authorization", "Bearer "+h.token)
			req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
			req.ContentLength = length
			rec := httptest.NewRecorder()
			h.router.ServeHTTP(rec, req)
			return rec.Code
		}
		if got := send(limit + 1); got != http.StatusRequestEntityTooLarge {
			t.Errorf("%s with %d bytes answered %d, want 413", path, limit+1, got)
		}
		if got := send(limit); got != http.StatusNotFound {
			t.Errorf("%s with %d bytes answered %d, want 404 for the unknown name", path, limit, got)
		}
	}
}
