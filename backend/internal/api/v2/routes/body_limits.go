// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"encoding/base64"
	"os"
	"strconv"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	maxGitHubWebhookBytes      = 25 << 20
	maxAzureDevOpsWebhookBytes = 10 << 20
	// The completion handler applies a 2 MiB limit once it authorizes a comparison work item.
	maxJobCompleteBytes = 256 << 20
	// bodyMargin is what a limit in LargeBodyLimits adds to the one its handler checks while it
	// reads, so that a body just over the limit still gets the handler's own message.
	bodyMargin = 64 << 10
)

// maxStateUploadBodyBytes fits the largest state in the JSON form of an upload, as base64.
var maxStateUploadBodyBytes = int64(base64.StdEncoding.EncodedLen(handlers.MaxStateUploadBytes)) + bodyMargin

// maxStateVersionBodyBytes fits two base64 values of the largest state: the state itself and its
// JSON form or outputs, which the CLI sends with it.
var maxStateVersionBodyBytes = 2*int64(base64.StdEncoding.EncodedLen(handlers.MaxStateUploadBytes)) + bodyMargin

// maxConfigurationUploadBytes is the limit of a configuration archive: 500 MiB, or
// STACKWEAVER_MAX_CONFIG_UPLOAD_MB.
func maxConfigurationUploadBytes() int64 {
	if mb, err := strconv.ParseInt(os.Getenv("STACKWEAVER_MAX_CONFIG_UPLOAD_MB"), 10, 64); err == nil && mb > 0 {
		return mb << 20
	}
	return 500 << 20
}

// LargeBodyLimits returns the routes that take a body larger than middleware.DefaultMaxBodyBytes,
// as "METHOD path", with the most each accepts. A route that needs more than the default is added
// here; the limit at its registration alone would not raise it.
func LargeBodyLimits() map[string]int64 {
	return map[string]int64{
		"PUT /api/v2/configuration-versions/:id/upload":                                                                            maxConfigurationUploadBytes(),
		"POST /api/v2/workspaces/:id/state-versions":                                                                               maxStateVersionBodyBytes,
		"POST /api/v2/vcs-connections/github/webhook":                                                                              maxGitHubWebhookBytes,
		"POST /api/v2/organizations/:name/registry/modules/:module_name/:provider/versions":                                        handlers.MaxModuleUploadBytes,
		"POST /api/v2/organizations/:name/registry-providers/:registry_name/:namespace/:provider_name/versions/:version/platforms": handlers.MaxProviderUploadBytes,
		"POST /api/v2/runner/jobs/:id/complete":                                                                                    maxJobCompleteBytes,
		"POST /api/v2/runner/jobs/:id/state":                                                                                       maxStateUploadBodyBytes,
		"POST /api/v2/runner/jobs/:id/kept-state":                                                                                  handlers.MaxKeptStateBytes + bodyMargin,
		"POST /api/v2/runner/jobs/:id/plan":                                                                                        handlers.MaxPlanFileBytes + bodyMargin,
		"POST /api/v2/runner/jobs/:id/plan-modules":                                                                                handlers.MaxPlanModulesBytes + bodyMargin,
		"POST /api/v2/runner/jobs/:id/snapshot":                                                                                    runnercontract.MaxSnapshotBytes + runnercontract.MaxManifestBytes + bodyMargin,
		"PUT /api/v2/runner/cache/:kind/:sha256":                                                                                   handlers.MaxCacheEntryBytes + bodyMargin,
	}
}
