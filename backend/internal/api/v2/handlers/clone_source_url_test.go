// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/security/gitargs"
	"github.com/michielvha/stackweaver/core/services/vcs"
)

// The clone URL the API hands an executor for an Azure DevOps name that needs escaping is one the
// executor accepts.
func TestCloneSourceOfEscapedAzureDevOpsNamesIsAccepted(t *testing.T) {
	provider := vcs.NewAzureDevOpsProvider(nil)
	conn := &models.VCSConnection{AccountName: "acme"}
	for repo, want := range map[string]string{
		"My Project/infra repo": "https://dev.azure.com/acme/My%20Project/_git/infra%20repo",
		"Platform (EU)/café":    "https://dev.azure.com/acme/Platform%20%28EU%29/_git/caf%C3%A9",
	} {
		src := cloneSourceFromURL(provider.BuildCloneURL(conn, "token", repo), "main")
		if src == nil {
			t.Errorf("%s: no clone source", repo)
			continue
		}
		if src.URL != want || src.Token != "token" {
			t.Errorf("%s: URL %q with token %q, want %q with the connection's", repo, src.URL, src.Token, want)
		}
		if !gitargs.HTTPSCloneURLRe.MatchString(src.URL) {
			t.Errorf("%s: the executor refuses %q", repo, src.URL)
		}
	}
}
