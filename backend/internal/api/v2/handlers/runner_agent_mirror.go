// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/security/urlredact"
)

// jobMirror supplies the addresses a job can use. Only the hosted launcher's
// cache verification path receives the deployment's upstream credentials.
func (h *RunnerAgentHandler) jobMirror() *runnercontract.Mirror {
	if h.mirror == nil {
		return nil
	}
	out := *h.mirror
	out.GalaxyServers = make([]runnercontract.GalaxyServer, len(h.mirror.GalaxyServers))

	for _, address := range []*string{
		&out.TofuReleasesURL, &out.TofuVersionIndexURL, &out.ProviderNetworkMirror,
		&out.PipIndexURL, &out.HTTPProxy, &out.HTTPSProxy,
	} {
		*address = urlredact.WithoutCredentials(*address)
	}
	for i, server := range h.mirror.GalaxyServers {
		out.GalaxyServers[i] = runnercontract.GalaxyServer{Name: server.Name, URL: urlredact.WithoutCredentials(server.URL)}
	}
	return &out
}
