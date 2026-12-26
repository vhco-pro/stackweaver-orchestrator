// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The registry's download links carry the installation's configured public address. What a request says
// about its address counts only when none is configured.

//go:build integration

package routes_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
)

func TestProviderDownloadLinks_UseThePublicAddress(t *testing.T) {
	type request struct{ proto, host, want string }
	for name, tc := range map[string]struct {
		configured string
		requests   []request
	}{
		"configured": {"https://sw.example.test/stack/", []request{
			{"", "", "https://sw.example.test"},
			{"http", "", "https://sw.example.test"},
			{"http", "other.example.test", "https://sw.example.test"},
		}},
		"not configured": {"", []request{
			{"", "", "http://request.example.test"},
			{"https", "", "https://request.example.test"},
			{"https, http", "", "https://request.example.test"},
			{"https://other.example.test/#", "", "http://request.example.test"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("STACKWEAVER_PUBLIC_URL", tc.configured)
			f := setupVCSInstallAuthz(t)
			provider := &models.Provider{ID: uuid.New(), OrganizationID: f.org.ID, Name: "widget", RegistryName: "public", Namespace: f.org.Name}
			version := &models.ProviderVersion{ID: uuid.New(), ProviderID: provider.ID, Version: "1.0.0", Protocols: "5.0", PublishedAt: time.Now()}
			platform := &models.ProviderPlatform{ID: uuid.New(), ProviderVersionID: version.ID, OS: "linux", Arch: "amd64", Filename: "widget.zip", Shasum: "0"}
			var answered int64
			t.Cleanup(func() {
				// The API counts a download after it has answered.
				var counted int64
				for deadline := time.Now().Add(10 * time.Second); counted < answered && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
					f.h.db.Model(&models.ProviderDownload{}).Where("provider_platform_id = ?", platform.ID).Count(&counted)
				}
				f.h.db.Exec("DELETE FROM provider_downloads WHERE provider_platform_id = ?", platform.ID)
				f.h.db.Delete(&models.ProviderPlatform{}, "id = ?", platform.ID)
				f.h.db.Delete(&models.ProviderVersion{}, "id = ?", version.ID)
				f.h.db.Delete(&models.Provider{}, "id = ?", provider.ID)
			})
			for _, row := range []any{provider, version, platform} {
				if err := f.h.db.Create(row).Error; err != nil {
					t.Fatalf("creating %T: %v", row, err)
				}
			}
			path := "/v1/providers/" + f.org.Name + "/widget/1.0.0"
			for _, r := range tc.requests {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path+"/download/linux/amd64", http.NoBody)
				req.Host = "request.example.test"
				if r.proto != "" {
					req.Header.Set("X-Forwarded-Proto", r.proto)
				}
				if r.host != "" {
					req.Header.Set("X-Forwarded-Host", r.host)
				}
				w := httptest.NewRecorder()
				f.h.router.ServeHTTP(w, req)
				var links struct {
					Binary string `json:"download_url"`
					Sums   string `json:"shasums_url"`
					Sig    string `json:"shasums_signature_url"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &links); err != nil || w.Code != http.StatusOK {
					t.Fatalf("download = %d %s (%v)", w.Code, w.Body, err)
				}
				answered++
				for _, link := range []string{links.Binary, links.Sums, links.Sig} {
					if !strings.HasPrefix(link, r.want+path+"/") {
						t.Errorf("scheme %q and host %q forwarded: link = %q, want it under %s", r.proto, r.host, link, r.want+path)
					}
				}
			}
		})
	}
}
