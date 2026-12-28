// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
)

const goldenGitRepository = "team/infra/network.git"

func init() {
	env := map[string]string{
		"STACKWEAVER_VCS_PRIVATE_HOSTS": "127.0.0.1",
		"ENCRYPTION_KEY":                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	registerWriteCases(
		writeCase{
			route:          "POST /api/v2/organizations/:name/vcs-connections/actions/scan-host-keys",
			env:            env,
			responseVaries: []string{"data.attributes.known-hosts", "data.attributes.keys.0.fingerprint", "data.id"},
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				server := gitfixture.NewSSH(t)
				w.publishAs(server.Address, "ssh://git@git.example.test:2222")
				target := w.path("/api/v2/organizations/:name/vcs-connections/actions/scan-host-keys")
				return w.jsonRequest(t, http.MethodPost, target, document("vcs-host-keys", map[string]any{"url": server.Address}))
			},
		},
		writeCase{
			route: "POST /api/v2/vcs-connections/:id/actions/test",
			env:   env,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id, _ := goldenHTTPSConnection(t, w)
				return goldenGitAction(t, w, id, "test")
			},
		},
		writeCase{
			route:          "PATCH /api/v2/vcs-connections/:id",
			env:            env,
			requestSecrets: []string{"data.attributes.token"},
			responseVariants: []writeResponseVariant{{requestSecrets: []string{}, prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := infraCreateVCSConnection(t, w)
				doc := document("vcs-connections", map[string]any{"organization-scoped": false})
				doc["data"].(map[string]any)["relationships"] = map[string]any{"allowed-projects": platformRefs("projects", w.id("projects"))}
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/vcs-connections/"+id, doc)
			}}},
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id, server := goldenHTTPSConnection(t, w)
				const candidate = "loopback-fixture-token"
				server.Protect("git", candidate)
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/vcs-connections/"+id,
					document("vcs-connections", map[string]any{"token": candidate, "test-repository": goldenGitRepository}))
			},
		},
		writeCase{
			route: "POST /api/v2/vcs-connections/:id/actions/activate-key",
			env:   env,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				server := gitfixture.NewSSH(t)
				gitfixture.NewRepo(t, server.Root, goldenGitRepository).Commit(nil)
				target := w.path("/api/v2/organizations/:name/vcs-connections")
				create := document("vcs-connections", map[string]any{
					"provider": "git", "account_name": "git-ssh", "auth-method": "ssh_key",
					"url": server.Address, "generate-key": true, "known-hosts": server.KnownHosts(),
				})
				id := dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, target, create)))
				staged := w.mustSend(t, w.jsonRequest(t, http.MethodPatch, "/api/v2/vcs-connections/"+id,
					document("vcs-connections", map[string]any{"generate-key": true})))
				publicKey := staged["data"].(map[string]any)["attributes"].(map[string]any)["pending-public-key"].(string)
				server.Authorize(publicKey)
				return goldenGitAction(t, w, id, "activate-key")
			},
		},
	)
}

func goldenHTTPSConnection(t *testing.T, w *writeRun) (string, *gitfixture.HTTPS) {
	t.Helper()
	server := gitfixture.NewHTTPS(t)
	gitfixture.NewRepo(t, server.Root, goldenGitRepository).Commit(nil)
	const active = "initial-loopback-fixture-token"
	server.Protect("git", active)
	w.publishAs(server.Address, "https://git.example.test")
	w.publishAs(strings.TrimSpace(server.CA), "<PEM certificate>")
	target := w.path("/api/v2/organizations/:name/vcs-connections")
	body := document("vcs-connections", map[string]any{
		"provider": "git", "account_name": "git-https", "auth-method": "token",
		"url": server.Address, "ca-certificate": server.CA, "token": active, "test-repository": goldenGitRepository,
	})
	return dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, target, body))), server
}

func goldenGitAction(t *testing.T, w *writeRun, id, action string) *http.Request {
	t.Helper()
	return w.jsonRequest(t, http.MethodPost, "/api/v2/vcs-connections/"+id+"/actions/"+action,
		document("vcs-connection-tests", map[string]any{"repository": goldenGitRepository}))
}
