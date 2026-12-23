// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package gitcredential

import (
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func TestNormalizeRequest(t *testing.T) {
	valid := []struct{ protocol, host, path, wantHost, wantPath string }{
		{"https", "GitHub.com", "/acme/modules.git", "github.com", "acme/modules"},
		{"https", "git.example.com:443", "acme/repo", "git.example.com", "acme/repo"},
		{"https", "git.example.com:8443", "acme/repo/", "git.example.com:8443", "acme/repo"},
		{"ssh", "git.example.com:22", "acme/repo.git", "git.example.com", "acme/repo"},
		{"ssh", "git.example.com:2222", "/group/sub/repo", "git.example.com:2222", "group/sub/repo"},
	}
	for _, tc := range valid {
		r, err := NormalizeRequest(tc.protocol, tc.host, tc.path)
		if err != nil || r.Host != tc.wantHost || r.Path != tc.wantPath {
			t.Errorf("NormalizeRequest(%q, %q, %q) = %+v, %v", tc.protocol, tc.host, tc.path, r, err)
		}
	}
	for _, tc := range []struct{ protocol, host, path string }{
		{"http", "git.example.com", "acme/repo"},
		{"https", "", "acme/repo"},
		{"https", "git.example.com", ""},
		{"https", "git.example.com", "acme/../other/repo"},
		{"https", "user@git.example.com", "acme/repo"},
		{"ssh", "git.example.com", "acme//repo"},
	} {
		if r, err := NormalizeRequest(tc.protocol, tc.host, tc.path); err == nil {
			t.Errorf("NormalizeRequest(%q, %q, %q) = %+v, want an error", tc.protocol, tc.host, tc.path, r)
		}
	}
}

func granted(id, kind, host, prefix string, level models.GitCredentialGrantLevel, age int) models.GrantedGitCredential {
	return models.GrantedGitCredential{
		Credential: models.GitCredential{ID: id, Kind: kind, Host: host, PathPrefix: prefix, CreatedAt: time.Unix(int64(1000-age), 0)},
		Level:      level,
	}
}

func TestSelect(t *testing.T) {
	https := models.GitCredentialKindHTTPSToken
	app := models.GitCredentialKindGitHubApp
	key := models.GitCredentialKindSSHKey
	ws, proj, glob := models.GitCredentialGrantWorkspace, models.GitCredentialGrantProject, models.GitCredentialGrantGlobal
	cases := []struct {
		name              string
		protocol, host, p string
		creds             []models.GrantedGitCredential
		want              string // "" for no grant
	}{
		{"no credentials", "https", "git.example.com", "acme/repo", nil, ""},
		{
			"host mismatch", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "other.example.com", "", ws, 1)},
			"",
		},
		{
			"protocol picks kind", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", ws, 1)},
			"",
		},
		{
			"https token matches host", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", glob, 1)},
			"a",
		},
		{
			"default port on credential host", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com:443", "", glob, 1)},
			"a",
		},
		{
			"non-default port must match", "https", "git.example.com:8443", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", glob, 1)},
			"",
		},
		{
			"prefix is whole segments", "https", "git.example.com", "acme-evil/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme", ws, 1)},
			"",
		},
		{
			"prefix matches below", "https", "git.example.com", "acme/modules/vpc",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme/modules", ws, 1)},
			"a",
		},
		{
			"prefix compares case-insensitively", "https", "github.com", "Acme/Repo",
			[]models.GrantedGitCredential{granted("a", app, "github.com", "acme", ws, 1)},
			"a",
		},
		{
			"prefix equal to full path", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme/repo", ws, 1)},
			"a",
		},
		{
			"ssh key without host matches any host", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("k", key, "", "", glob, 1)},
			"k",
		},
		{
			"set host beats empty host", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("any", key, "", "", ws, 5), granted("host", key, "git.example.com", "", glob, 1)},
			"host",
		},
		{
			"longer prefix beats grant level", "https", "git.example.com", "acme/modules/vpc",
			[]models.GrantedGitCredential{granted("short", https, "git.example.com", "acme", ws, 5), granted("long", https, "git.example.com", "acme/modules", glob, 1)},
			"long",
		},
		{
			"workspace beats project beats global", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("g", https, "git.example.com", "acme", glob, 9), granted("p", https, "git.example.com", "acme", proj, 8), granted("w", https, "git.example.com", "acme", ws, 1)},
			"w",
		},
		{
			"project beats global", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("g", https, "git.example.com", "", glob, 9), granted("p", https, "git.example.com", "", proj, 1)},
			"p",
		},
		{
			"oldest wins a full tie", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("young", https, "git.example.com", "", ws, 1), granted("old", https, "git.example.com", "", ws, 9)},
			"old",
		},
		{
			"id breaks an equal age", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("b", https, "git.example.com", "", ws, 3), granted("a", https, "git.example.com", "", ws, 3)},
			"a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NormalizeRequest(tc.protocol, tc.host, tc.p)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := Select(r, tc.creds)
			if tc.want == "" {
				if ok {
					t.Fatalf("Select chose %s, want no grant", got.Credential.ID)
				}
				return
			}
			if !ok || got.Credential.ID != tc.want {
				t.Fatalf("Select = %s (%v), want %s", got.Credential.ID, ok, tc.want)
			}
		})
	}
}

func TestRepositoryPath(t *testing.T) {
	for in, want := range map[string]string{"acme/repo": "acme/repo", "acme/modules/vpc": "acme/modules"} {
		if got, err := GitHubRepository(in); err != nil || got != want {
			t.Errorf("GitHubRepository(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := GitHubRepository("acme"); err == nil {
		t.Error("GitHubRepository accepted a path without a repository")
	}
}
