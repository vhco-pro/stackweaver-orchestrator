// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/crypto/ssh"
)

// gitCredentialPrivateKey is an OpenSSH private key made for one case. It is a request secret, so
// the fixture shows the secret placeholder and a fresh key per run does not churn it.
func gitCredentialPrivateKey(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating an SSH key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatalf("encoding the SSH key: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

// gitCredentialHTTPSToken is a native https-token credential for one host and owner, granted to
// every workspace of the organization so a run of the seeded workspace is served by it.
func gitCredentialHTTPSToken() map[string]any {
	return document("git-credentials", map[string]any{
		"name":        "golden-write-modules-token",
		"kind":        models.GitCredentialKindHTTPSToken,
		"host":        "git.example.com",
		"path-prefix": "platform",
		"username":    "deploy",
		"token":       "golden-write-git-token",
		"global":      true,
	})
}

// gitCredentialRunToken creates a global https-token credential, starts a run on an isolated
// launcher and mints the run's job token, which is what the executor's credential helper holds.
// A launcher that runs several in-process jobs at once is refused every credential, so the
// launcher here places jobs in their own containers.
func gitCredentialRunToken(t *testing.T, w *writeRun) (runID, token string) {
	t.Helper()
	w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/git-credentials"), gitCredentialHTTPSToken()))
	r := infraRegisterRunner(t, w)
	if err := w.db.Model(&models.Runner{}).Where("id = ?", r.id).Update("driver", runnercontract.DriverContainer).Error; err != nil {
		t.Fatalf("placing the launcher's jobs in containers: %v", err)
	}
	runID = infraStartedRun(t, w, r)
	minted := w.mustSend(t, infraRunnerRequest(t, w, r.token, "/api/v2/runner/jobs/"+runID+"/token",
		map[string]any{"attempt": 1, "phase": "plan", "run_type": "plan"}))
	token, _ = minted["token"].(string)
	if token == "" {
		t.Fatal("minting the executor token returned none")
	}
	return runID, token
}

// Git credentials for private module sources: the native git-credentials routes, TFE's ssh-keys
// routes and workspace ssh-key relationship over the ssh-key kind, and the runner routes the
// executor uses during tofu init. The seed holds one ssh-key credential, granted to a workspace.
func init() {
	// A grant has to exist before it can be revoked; granting one that exists changes nothing.
	revoke := func(route, resourceType, family string) writeCase {
		return writeCase{
			route: "DELETE " + route,
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				body := platformRefs(resourceType, w.id(family))
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path(route), body))
				return w.jsonRequest(t, http.MethodDelete, w.path(route), body)
			},
		}
	}
	registerWriteCases(
		writeCase{
			// The token is write-only: it goes in here and a read answers only that one is set.
			route: "POST /api/v2/organizations/:name/git-credentials",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := gitCredentialHTTPSToken()
				doc["data"].(map[string]any)["attributes"].(map[string]any)["global"] = false
				doc["data"].(map[string]any)["relationships"] = map[string]any{
					"workspaces": platformRefs("workspaces", w.id("workspaces")),
					"projects":   platformRefs("projects", w.id("projects")),
				}
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/git-credentials"), doc)
			},
			requestSecrets: []string{"data.attributes.token"},
		},
		writeCase{
			// The seeded deploy key is narrowed to one group and pinned to a second host key. The
			// private key is not sent, so the stored one is kept.
			route: "PATCH /api/v2/git-credentials/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/git-credentials/:id"),
					document("git-credentials", map[string]any{
						"path-prefix": "platform/modules",
						"known-hosts": "git.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGIXVT2Y15Km8ECjVbLqqgNvBzLyeMLvbOMuOzLvHo7v",
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/git-credentials/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/git-credentials/:id"), nil)
			},
		},
		writeCase{
			route: "POST /api/v2/git-credentials/:id/relationships/workspaces",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/git-credentials/:id/relationships/workspaces"),
					platformRefs("workspaces", w.id("workspaces")))
			},
		},
		revoke("/api/v2/git-credentials/:id/relationships/workspaces", "workspaces", "workspaces"),
		writeCase{
			route: "POST /api/v2/git-credentials/:id/relationships/projects",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/git-credentials/:id/relationships/projects"),
					platformRefs("projects", w.id("projects")))
			},
		},
		revoke("/api/v2/git-credentials/:id/relationships/projects", "projects", "projects"),

		// --- TFE ssh-keys ----------------------------------------------------------------------
		writeCase{
			// TFE's ssh-key is a name and the key text, which is write-only.
			route: "POST /api/v2/organizations/:name/ssh-keys",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ssh-keys"),
					document("ssh-keys", map[string]any{"name": "golden-write-deploy-key", "value": gitCredentialPrivateKey(t)}))
			},
			requestSecrets: []string{"data.attributes.value"},
		},
		writeCase{
			// TFE changes only the name.
			route: "PATCH /api/v2/ssh-keys/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ssh-keys/:id"),
					document("ssh-keys", map[string]any{"name": "golden-write-renamed-key"}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ssh-keys/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ssh-keys/:id"), nil)
			},
		},
		writeCase{
			// data.attributes.id names the key, as go-tfe sends it; null unassigns it. The answer is
			// the workspace, with its ssh-key relationship.
			route: "PATCH /api/v2/workspaces/:id/relationships/ssh-key",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/workspaces/:id/relationships/ssh-key"),
					document("workspaces", map[string]any{"id": w.id("ssh-keys")}))
			},
		},

		// --- runner control plane --------------------------------------------------------------
		writeCase{
			// The executor's credential helper forwards one repository fetch of tofu init and gets
			// the credential that serves it. The secret is in this answer and nowhere else.
			route: "POST /api/v2/runner/jobs/:id/git-credential",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				runID, token := gitCredentialRunToken(t, w)
				return infraRunnerRequest(t, w, token, "/api/v2/runner/jobs/"+runID+"/git-credential",
					map[string]any{"protocol": "https", "host": "git.example.com", "path": "platform/modules/network.git"})
			},
			responseSecrets: []string{"password"},
		},
		writeCase{
			// Once tofu init returns, the executor closes the attempt's credential window.
			route: "DELETE /api/v2/runner/jobs/:id/git-credential",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				runID, token := gitCredentialRunToken(t, w)
				req := w.rawRequest(http.MethodDelete, "/api/v2/runner/jobs/"+runID+"/git-credential", "", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
		},
		writeCase{
			// The plan phase stages the modules it installed; the saved plan's upload binds them by
			// the digest this answers. The body is the archive itself.
			route: "POST /api/v2/runner/jobs/:id/plan-modules",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				r := infraRegisterRunner(t, w)
				runID := infraStartedRun(t, w, r)
				minted := w.mustSend(t, infraRunnerRequest(t, w, r.token, "/api/v2/runner/jobs/"+runID+"/token",
					map[string]any{"attempt": 1, "phase": "plan", "run_type": "plan"}))
				token, _ := minted["token"].(string)
				if token == "" {
					t.Fatal("minting the executor token returned none")
				}
				req := w.rawRequest(http.MethodPost, "/api/v2/runner/jobs/"+runID+"/plan-modules", "application/x-tar",
					[]byte("golden write modules archive"))
				req.Header.Set("Authorization", "Bearer "+token)
				return req
			},
		},
	)
}
