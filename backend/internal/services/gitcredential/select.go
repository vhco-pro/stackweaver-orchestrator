// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package gitcredential decides which organization Git credential, if any, serves one git fetch of
// a run's tofu init.
package gitcredential

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/michielvha/stackweaver/core/models"
)

// Protocols a request may name.
const (
	ProtocolHTTPS = "https"
	ProtocolSSH   = "ssh"
)

// Request is one normalized credential request: the protocol, the host with any non-default port,
// and the repository path without slashes or a .git suffix.
type Request struct {
	Protocol string
	Host     string
	Path     string
}

// NormalizeRequest validates and normalizes what Git asked for. It lower-cases the host and drops
// the protocol's default port, and refuses a path with empty, dot or dot-dot segments.
func NormalizeRequest(protocol, host, path string) (Request, error) {
	if protocol != ProtocolHTTPS && protocol != ProtocolSSH {
		return Request{}, fmt.Errorf("protocol must be %s or %s", ProtocolHTTPS, ProtocolSSH)
	}
	h, err := models.NormalizeGitHost(host)
	if err != nil {
		return Request{}, fmt.Errorf("host: %w", err)
	}
	p := strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if p == "" {
		return Request{}, errors.New("path is required")
	}
	if _, err := models.NormalizeGitPathPrefix(p); err != nil {
		return Request{}, fmt.Errorf("path: %w", err)
	}
	return Request{Protocol: protocol, Host: dropDefaultPort(protocol, h), Path: p}, nil
}

func dropDefaultPort(protocol, host string) string {
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if (protocol == ProtocolHTTPS && port == "443") || (protocol == ProtocolSSH && port == "22") {
		if strings.Contains(name, ":") {
			return "[" + name + "]"
		}
		return name
	}
	return host
}

// Select returns the credential that serves the request, by the order the feature document gives:
// a credential with a host over one without, then the longest path prefix, then the most specific
// grant, then the oldest, then the lowest ID. Paths compare case-insensitively.
func Select(r Request, granted []models.GrantedGitCredential) (models.GrantedGitCredential, bool) {
	var candidates []models.GrantedGitCredential
	for _, g := range granted {
		if matches(r, g.Credential) {
			candidates = append(candidates, g)
		}
	}
	if len(candidates) == 0 {
		return models.GrantedGitCredential{}, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if (a.Credential.Host != "") != (b.Credential.Host != "") {
			return a.Credential.Host != ""
		}
		if la, lb := segments(a.Credential.PathPrefix), segments(b.Credential.PathPrefix); la != lb {
			return la > lb
		}
		if a.Level != b.Level {
			return a.Level < b.Level
		}
		if !a.Credential.CreatedAt.Equal(b.Credential.CreatedAt) {
			return a.Credential.CreatedAt.Before(b.Credential.CreatedAt)
		}
		return a.Credential.ID < b.Credential.ID
	})
	return candidates[0], true
}

func matches(r Request, c models.GitCredential) bool {
	if c.Protocol() != r.Protocol {
		return false
	}
	if c.Host == "" {
		if c.Kind != models.GitCredentialKindSSHKey {
			return false
		}
	} else if dropDefaultPort(r.Protocol, c.Host) != r.Host {
		return false
	}
	if c.PathPrefix == "" {
		return true
	}
	path, prefix := strings.ToLower(r.Path), strings.ToLower(c.PathPrefix)
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func segments(prefix string) int {
	if prefix == "" {
		return 0
	}
	return strings.Count(prefix, "/") + 1
}

// GitHubRepository returns the owner/repo a GitHub path names: its first two segments.
func GitHubRepository(path string) (string, error) {
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("%q does not name an owner and repository", path)
	}
	return parts[0] + "/" + parts[1], nil
}
