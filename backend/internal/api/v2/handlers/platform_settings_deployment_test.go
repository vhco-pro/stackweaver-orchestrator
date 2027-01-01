// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/settings"
)

// The deployment's runner settings read back, read-only, on platform-settings (#933, D0, D15): what
// the chart and env files set, and not one secret among them.
func TestDeploymentSettings(t *testing.T) {
	env := map[string]string{ //nolint:gosec // G101: test fixtures, made-up values
		"IMAGES_ALLOWED_REGISTRIES":                      "ghcr.io/acme, quay.io",
		"STACKWEAVER_HOSTED_DEFAULT_MAX_CONCURRENT_JOBS": "6",
		settings.EnvProviderLockModeDefault:              "readonly",
		"STACKWEAVER_RUN_TIMEOUT_DEFAULT":                "5400",
		"STACKWEAVER_SYNC_TIMEOUT":                       "900",
		"STACKWEAVER_JOB_LOG_MAX_BYTES":                  "1048576",
		"CACHE_SIZE_LIMIT":                               "20Gi",
		"STORAGE_QUOTA":                                  "1Ki",
		"RUNNER_RATE_LIMIT_RPS":                          "50",
		"TOFU_RELEASES_URL":                              "https://mirror.internal/tofu",
		"STACKWEAVER_GALAXY_SERVERS":                     "hub=https://hub.internal/api/",
		"STACKWEAVER_GALAXY_SERVER_HUB_TOKEN":            "hub-s3cret",
		"STACKWEAVER_JOB_HTTPS_PROXY":                    "http://proxyuser:proxy-s3cret@proxy.internal:3128",
		"STACKWEAVER_JOB_CA_FILE":                        "/etc/ca.pem",
	}
	readFile := func(string) ([]byte, error) { return []byte("-----BEGIN CERTIFICATE-----\nca-body\n"), nil }
	got := deploymentSettings(func(k string) string { return env[k] }, readFile)
	if got.StorageQuota != 1024 {
		t.Errorf("storage quota = %d, want 1024", got.StorageQuota)
	}
	if len(got.ImagesAllowedRegistries) != 2 || got.HostedDefaultMaxConcurrentJobs != 6 || got.RunTimeoutDefault != 5400 ||
		got.SyncTimeout != 900 || got.JobLogMaxBytes != 1<<20 || got.CacheSizeLimit != 20<<30 {
		t.Errorf("settings = %+v", got)
	}
	if got.RunnerRateLimit.RPS != 50 || got.RunnerRateLimit.Burst != 40 || got.JobRateLimit.RPS != 20 {
		t.Errorf("rate budgets = %+v / %+v", got.RunnerRateLimit, got.JobRateLimit)
	}
	if got.Mirror == nil || !got.Mirror.HasCACertificates || len(got.Mirror.GalaxyServers) != 1 {
		t.Fatalf("mirror = %+v", got.Mirror)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hub-s3cret", "proxy-s3cret", "ca-body"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%q is in the platform settings: %s", secret, raw)
		}
	}
	for _, want := range []string{`"provider-lock-mode-default":"readonly"`, `"images-allowed-registries"`, `"runner-rate-limit"`, `"https://hub.internal/api/"`, `"http://proxy.internal:3128"`, `"has-ca-certificates":true`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}

	d := deploymentSettings(func(string) string { return "" }, func(string) ([]byte, error) { return nil, errors.New("unset") })
	if d.ImagesAllowedRegistries == nil || d.Mirror != nil || d.RunTimeoutDefault != 7200 || d.SyncTimeout != 3600 || d.CacheSizeLimit != 50<<30 {
		t.Errorf("defaults = %+v, want an empty allowlist, no mirror and the documented defaults", d)
	}
}

// The read shows the operator's maximum beside the default, and the built-in 24 hours when none is
// set (#1618, D4).
func TestDeploymentSettings_RunTimeoutMax(t *testing.T) {
	for value, want := range map[string]string{"": `"run-timeout-max":86400`, "172800": `"run-timeout-max":172800`} {
		getenv := func(name string) string {
			if name == settings.EnvRunTimeoutMax {
				return value
			}
			return ""
		}
		raw, err := json.Marshal(deploymentSettings(getenv, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), want) {
			t.Errorf("with %s=%q the settings hold no %s: %s", settings.EnvRunTimeoutMax, value, want, raw)
		}
	}
}

// The hosts that captures may clone public submodules from are read back as they take effect (#1628,
// AC-13).
func TestDeploymentSettings_SubmodulePublicHosts(t *testing.T) {
	for value, want := range map[string]string{
		"": `"submodule-public-hosts":[]`,
		"git.example.test, https://not-a-host.test": `"submodule-public-hosts":["git.example.test"]`,
	} {
		getenv := func(name string) string {
			if name == settings.EnvSubmodulePublicHosts {
				return value
			}
			return ""
		}
		raw, err := json.Marshal(deploymentSettings(getenv, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), want) {
			t.Errorf("with %s=%q the settings hold no %s: %s", settings.EnvSubmodulePublicHosts, value, want, raw)
		}
	}
}

func TestDeploymentSettings_RegistryLimits(t *testing.T) {
	env := map[string]string{
		"STACKWEAVER_REGISTRY_STORAGE_LIMIT":                             "10Gi",
		"STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES":                  "3",
		"STACKWEAVER_REGISTRY_MAX_CONCURRENT_PUBLISHES_PER_ORGANIZATION": "3",
	}
	raw, err := json.Marshal(deploymentSettings(func(key string) string { return env[key] }, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"registry-storage-limit":10737418240`,
		`"registry-max-concurrent-publishes":3`,
		`"registry-max-concurrent-publishes-per-organization":2`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("deployment settings do not include %s", want)
		}
	}
}

// Every URL of the mirror block reads back without its user information, whichever setting it is.
func TestDeploymentSettingsMirrorURLsCarryNoCredentials(t *testing.T) {
	const userinfo = "mirroruser:mirror-s3cret@"
	env := map[string]string{ //nolint:gosec // G101: test fixtures, made-up values
		"TOFU_RELEASES_URL":               "https://" + userinfo + "releases.internal/tofu",
		"TOFU_VERSION_INDEX_URL":          "https://" + userinfo + "index.internal/api.json?token=fixture-query#fixture-fragment",
		"STACKWEAVER_PROVIDER_MIRROR_URL": "https://" + userinfo + "providers.internal/v1/",
		"STACKWEAVER_GALAXY_SERVERS":      "hub=https://" + userinfo + "hub.internal/api/",
		"STACKWEAVER_PIP_INDEX_URL":       "https://" + userinfo + "pip.internal/simple",
		"STACKWEAVER_JOB_HTTP_PROXY":      "http://" + userinfo + "proxy.internal:3128",
		"STACKWEAVER_JOB_HTTPS_PROXY":     userinfo + "sproxy.internal:3128",
	}
	raw, err := json.Marshal(deploymentSettings(func(k string) string { return env[k] }, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"mirroruser", "mirror-s3cret", "fixture-query", "fixture-fragment"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%q is in the platform settings: %s", secret, raw)
		}
	}
	for _, want := range []string{
		`"https://releases.internal/tofu"`, `"https://index.internal/api.json"`, `"https://providers.internal/v1/"`,
		`"https://hub.internal/api/"`, `"https://pip.internal/simple"`, `"http://proxy.internal:3128"`, `"sproxy.internal:3128"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in %s", want, raw)
		}
	}
}
