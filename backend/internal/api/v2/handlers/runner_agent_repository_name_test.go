// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import "testing"

// A GitHub App connection's repository is taken as owner/name and nothing else.
func TestGitHubRepositoryName(t *testing.T) {
	for _, name := range []string{"acme/infra", "Acme-Corp/terraform-aws-vpc", "jane_acme/dot.files", "a/b", "acme/.github", "o/under_score"} {
		if !githubRepositoryName.MatchString(name) {
			t.Errorf("%q is refused, want it taken as a repository name", name)
		}
	}
	for _, name := range []string{
		"", "infra", "acme/", "/infra", "acme/infra/extra", "acme/infra.git/", "https://github.com/acme/infra",
		"https://someone:secret@github.com/acme/infra.git", "git@github.com:acme/infra.git", "acme/in fra", "acme/infra\n", "-acme/infra", "acme/infra?x=1",
	} {
		if githubRepositoryName.MatchString(name) {
			t.Errorf("%q is taken as a repository name", name)
		}
	}
}
