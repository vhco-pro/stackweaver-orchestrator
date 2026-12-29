// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const goldenGitHubToken = "golden-github-fixture"

var goldenGitHubRepositoryIDs = map[string]int{
	"stackweaver-demo/ansible-playbooks": 42,
	"stackweaver-demo/inventories":       43,
}

func serveGoldenGitHubRepositories(t *testing.T) {
	t.Helper()
	real := http.DefaultTransport
	http.DefaultTransport = goldenGitHubRepositories{next: real}
	t.Cleanup(func() { http.DefaultTransport = real })
}

type goldenGitHubRepositories struct{ next http.RoundTripper }

func (g goldenGitHubRepositories) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.github.com" {
		return g.next.RoundTrip(req)
	}
	name := strings.TrimPrefix(req.URL.Path, "/repos/")
	id, found := goldenGitHubRepositoryIDs[name]
	status, body := http.StatusNotFound, `{"message":"Not Found"}`
	if found && req.Method == http.MethodGet && req.Header.Get("Authorization") == "Bearer "+goldenGitHubToken {
		status, body = http.StatusOK, fmt.Sprintf(`{"id":%d,"full_name":%q,"default_branch":"main"}`, id, name)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}
