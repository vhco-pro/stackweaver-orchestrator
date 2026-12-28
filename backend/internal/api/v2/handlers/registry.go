// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
)

// HandleServiceDiscovery handles the Terraform service discovery endpoint
// GET /.well-known/terraform.json
// This endpoint is used by Terraform CLI and terraform-provider-tfe to discover available services
// Based on terraform-provider-tfe source code analysis:
// - The provider checks for "tfe.v2.2" service ID (see terraform-provider-tfe/internal/client/client.go:29)
// - If not found, it returns: "host does not support tfe version v2.2"
// CLI checks for
// - tfe.v2: Terraform Enterprise API v2 (base version)
// - tfe.v2.1: Terraform Enterprise API v2.1 (specific version required by newer Terraform CLI)
// - modules.v1: Module registry service
// - providers.v1: Provider registry service
func HandleServiceDiscovery(c *gin.Context) {
	authz := "/oauth/authorize"
	if appURL, err := url.Parse(os.Getenv("STACKWEAVER_APP_URL")); err == nil && (appURL.Scheme == "https" || appURL.Scheme == "http") && appURL.Hostname() != "" {
		authz = path.Join("/", appURL.EscapedPath(), authz)
		appOrigin := appURL.Scheme + "://" + appURL.Host
		if !strings.EqualFold(appOrigin, requestOrigin(c)) {
			authz = appOrigin + authz
		}
	}

	c.JSON(http.StatusOK, ServiceDiscoveryResponse{
		TFEV2:       "/api/v2/",       // Terraform Enterprise API v2 (base version)
		TFEV21:      "/api/v2/",       // Terraform Enterprise API v2.1 (required by newer Terraform CLI)
		TFEV22:      "/api/v2/",       // Terraform Enterprise API v2.2 (required by terraform-provider-tfe)
		ModulesV1:   "/v1/modules/",   // Module registry service
		ProvidersV1: "/v1/providers/", // Provider registry service
		// login.v1: enables `terraform login <host>` (OAuth2 authorization-code +
		// PKCE). `authz` is the SPA page that mints a one-time code against the
		// authenticated browser session; `token` is the public API endpoint the
		// CLI exchanges that code at for a TFE-style API token. `ports` is the
		// loopback port range Terraform may bind for its redirect listener.
		LoginV1: ServiceDiscoveryLogin{ //nolint:gosec // G101: these are public endpoint paths, not credentials
			Client:     "terraform-cli",
			GrantTypes: []string{"authz_code"},
			Authz:      authz,
			Token:      "/api/v2/oauth/token",
			Ports:      []int{10000, 10010},
		},
	})
}
