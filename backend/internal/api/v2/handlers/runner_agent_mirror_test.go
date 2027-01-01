// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

func TestJobMirrorOmitsDeploymentCredentials(t *testing.T) {
	const bare = "https://mirror.example.test"
	const authenticated = "https://operator:fixture@mirror.example.test" //nolint:gosec // G101: a placeholder credential
	const proxy = "operator:fixture@proxy.example.test:3128"
	h := &RunnerAgentHandler{mirror: &runnercontract.Mirror{
		ProviderNetworkMirror: authenticated,
		PipIndexURL:           authenticated,
		HTTPSProxy:            proxy,
		TofuVersionIndexURL:   bare + "/index.json?token=fixture#fragment",
		GalaxyServers:         []runnercontract.GalaxyServer{{URL: authenticated, Token: "fixture-token"}},
	}}
	got := h.jobMirror()
	if len(settings.MirrorURLCredentials(got)) != 0 {
		t.Error("the job mirror still carries URL credentials")
	}
	if got.HTTPSProxy != "proxy.example.test:3128" || got.PipIndexURL != bare {
		t.Error("job proxy or package index is not credential-free")
	}
	if got.ProviderNetworkMirror != bare || got.GalaxyServers[0].URL != bare || got.GalaxyServers[0].Token != "" {
		t.Error("job provider or Galaxy mirror is not credential-free")
	}
	if got.TofuVersionIndexURL != bare+"/index.json" {
		t.Error("job version index still has URL credentials")
	}
	if h.mirror.HTTPSProxy != proxy || h.mirror.PipIndexURL != authenticated ||
		h.mirror.ProviderNetworkMirror != authenticated || h.mirror.GalaxyServers[0].Token != "fixture-token" ||
		h.mirror.TofuVersionIndexURL != bare+"/index.json?token=fixture#fragment" {
		t.Error("filtering changed the deployment's configured mirror block")
	}
}

func TestJobMirrorStripsSchemalessProxyCredentials(t *testing.T) {
	h := &RunnerAgentHandler{mirror: &runnercontract.Mirror{HTTPProxy: "operator:fixture@proxy.example.test:3128"}}
	if got := h.jobMirror().HTTPProxy; got != "proxy.example.test:3128" {
		t.Error("the job received the wrong proxy address")
	}
}
