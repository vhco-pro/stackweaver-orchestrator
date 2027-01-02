// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	lists "github.com/michielvha/stackweaver/backend/internal/api/v2/openapi/catalogue"
)

// AC-01: independently of the generator, the writes the router's served catalogue lists are
// exactly the write fixtures accepted with the harness's API token under /api/v2, classified by
// the wall, with a body a client can send and no exclusion.
func TestCatalogueWriteEligibility(t *testing.T) {
	h := setupGoldenHarness(t)
	srv := httptest.NewServer(h.router)
	t.Cleanup(srv.Close)
	cat := catalogueClient(t, srv.URL, h.token).Catalogue()

	got := map[string]bool{}
	for _, op := range cat.Operations {
		if op.Method != "GET" {
			got[op.Method+" "+op.Path] = true
		}
	}
	sendable := []string{"application/json", "application/vnd.api+json", "application/octet-stream", "application/gzip"}
	files, err := filepath.Glob("testdata/golden/writes/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no write fixtures: %v", err)
	}
	want := map[string]bool{}
	callbacks := map[string]string{}
	for _, file := range files {
		raw, err := os.ReadFile(file) //nolint:gosec // committed fixtures
		if err != nil {
			t.Fatal(err)
		}
		var fx struct {
			Method     string `json:"method"`
			Path       string `json:"path"`
			Status     int    `json:"status"`
			Credential string `json:"credential"`
			Named      any    `json:"named"`
			Request    struct {
				ContentType string `json:"content_type"`
				TakesNone   bool   `json:"takes_none"`
			} `json:"request"`
		}
		if err := json.Unmarshal(raw, &fx); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, cb := range []string{"/api/v2/zitadel/actions/", "/api/v2/vcs-connections/azure-devops/webhook", "/callback"} {
			if strings.Contains(fx.Path, cb) {
				callbacks[fx.Method+" "+fx.Path] = fx.Credential
			}
		}
		excluded := slices.ContainsFunc(lists.Exclusions, func(e lists.Exclusion) bool { return e.Matches(fx.Path) })
		if fx.Named != nil || fx.Status < 200 || fx.Status > 299 || fx.Credential != "api-token" || excluded ||
			!strings.HasPrefix(fx.Path, "/api/v2/") || !middleware.WallClassified(fx.Path) ||
			(!fx.Request.TakesNone && !slices.Contains(sendable, fx.Request.ContentType)) {
			continue
		}
		want[fx.Method+" "+openAPIPath(fx.Path)] = true
	}
	for k := range want {
		if !got[k] {
			t.Errorf("%s is an eligible write and is not in the catalogue", k)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("%s is in the catalogue and is not an eligible write", k)
		}
	}
	t.Logf("%d writes in the catalogue; machine callbacks and their recorded credential: %v", len(got), callbacks)
}
