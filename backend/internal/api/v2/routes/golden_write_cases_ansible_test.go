// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration
// +build integration

package routes_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"golang.org/x/crypto/ssh"
)

// ansibleCreated performs a create a case needs before the write it records and returns the new
// row's identifier.
func ansibleCreated(t *testing.T, w *writeRun, target string, doc map[string]any) string {
	t.Helper()
	return dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, target, doc)))
}

// ansibleAWSCredential creates the cloud credential an AWS inventory source authenticates with.
// The seeded credential is an SSH one, which a source refuses. It belongs to the seeded inventory's
// project: a source takes no credential of another one.
func ansibleAWSCredential(t *testing.T, w *writeRun) string {
	t.Helper()
	return ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/credentials"),
		related(document("ansible-credentials", map[string]any{
			"name":                  "golden-write-aws",
			"credential-type":       "aws",
			"aws-access-key-id":     "golden-write-access-key-id",
			"aws-secret-access-key": "golden-write-secret-access-key",
		}), "project", "projects", ansibleProject(t, w)))
}

// ansiblePrivateKey is a new private key that passphrase opens: the API reads the key it is sent.
func ansiblePrivateKey(t *testing.T, passphrase string) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

// ansibleRelatedMany adds a to-many relationship to a document built by document.
func ansibleRelatedMany(doc map[string]any, name, resourceType string, ids ...string) map[string]any {
	data := doc["data"].(map[string]any)
	rels, _ := data["relationships"].(map[string]any)
	if rels == nil {
		rels = map[string]any{}
		data["relationships"] = rels
	}
	refs := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		refs = append(refs, map[string]any{"type": resourceType, "id": id})
	}
	rels[name] = map[string]any{"data": refs}
	return doc
}

// ansibleVCSConnection gives the seeded organization a VCS connection and returns its identifier.
//
// The seed has none, because a real one is the result of an OAuth exchange with a provider. The
// routes that use it here only name a connection: they store its identifier and queue the clone
// for a runner. A token-based GitHub connection is the kind whose clone URL is built without
// asking GitHub for anything.
func ansibleVCSConnection(t *testing.T, w *writeRun) string {
	t.Helper()
	var org models.Organization
	if err := w.db.Select("id").Where("name = ?", w.org()).First(&org).Error; err != nil {
		t.Fatalf("read the seeded organization: %v", err)
	}
	conn := models.VCSConnection{
		OrganizationID: org.ID,
		Provider:       models.VCSProviderGitHub,
		AccountName:    "stackweaver-demo",
		AccountType:    "organization",
		AccessToken:    goldenGitHubToken,
	}
	if err := w.db.Create(&conn).Error; err != nil {
		t.Fatalf("create a VCS connection: %v", err)
	}
	return conn.ID.String()
}

// ansibleVCSInventoryDocument is a VCS inventory of the project of ansibleAWSCredential. It names no
// connection: a credential is approved for the repository a connection reads, so attaching one to an
// inventory with a connection asks the VCS provider.
func ansibleVCSInventoryDocument(t *testing.T, w *writeRun) map[string]any {
	t.Helper()
	return related(
		document("ansible-inventories", map[string]any{
			"name":           "golden-write-aws-fleet",
			"description":    "Recorded by the golden write harness",
			"inventory-type": "vcs",
			"vcs-repository": "stackweaver-demo/inventories",
			"vcs-branch":     "main",
			"inventory-path": "aws/fleet.aws_ec2.yml",
		}),
		"project", "projects", ansibleProject(t, w))
}

// ansibleSyncedVCSInventory gives the seeded project a VCS inventory whose file sync has applied
// once, the target an inventory_sync schedule needs (#1112), and returns its identifier.
func ansibleSyncedVCSInventory(t *testing.T, w *writeRun) string {
	t.Helper()
	conn, err := uuid.Parse(ansibleVCSConnection(t, w))
	if err != nil {
		t.Fatal(err)
	}
	project, err := uuid.Parse(w.id("projects"))
	if err != nil {
		t.Fatal(err)
	}
	var org models.Organization
	if err := w.db.Select("id").Where("name = ?", w.org()).First(&org).Error; err != nil {
		t.Fatalf("read the seeded organization: %v", err)
	}
	inv := models.AnsibleInventory{
		OrganizationID: org.ID, ProjectID: &project, Name: "azure-production", Type: models.InventoryTypeVCS,
		VCSConnectionID: &conn, VCSRepository: "stackweaver-demo/inventories", VCSBranch: "main", InventoryPath: "azure/production.azure_rm.yml",
		LastSyncSequence: 1, AppliedSyncSequence: 1, LastSyncStatus: "successful",
	}
	if err := w.db.Create(&inv).Error; err != nil {
		t.Fatalf("create a VCS inventory: %v", err)
	}
	return inv.ID.String()
}

// Write cases for the Ansible inventories and what hangs off one: hosts, groups, dynamic sources
// and ad hoc commands.
func init() {
	registerWriteCases(
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/inventories",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/inventories"), related(
					document("ansible-inventories", map[string]any{
						"name":           "golden-write-inventory",
						"description":    "Recorded by the golden write harness",
						"inventory-type": "static",
						"variables":      map[string]any{"ansible_user": "deploy", "ntp_server": "time.example.com"},
					}),
					"project", "projects", w.id("projects")))
			},
			responseVariants: []writeResponseVariant{
				{
					// A VCS inventory whose file sync uses a cloud credential (#1320).
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/inventories"),
							related(ansibleVCSInventoryDocument(t, w), "credential", "ansible-credentials", ansibleAWSCredential(t, w)))
					},
				},
				{
					// A VCS inventory that reads its file through a connection.
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/inventories"),
							related(ansibleVCSInventoryDocument(t, w), "vcs-connection", "vcs-connections", ansibleVCSConnection(t, w)))
					},
				},
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/inventories/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/inventories/:id"),
					document("ansible-inventories", map[string]any{
						"description": "Updated by the golden write harness",
						"variables":   map[string]any{"ansible_user": "deploy", "ansible_port": 2222},
					}))
			},
			responseVariants: []writeResponseVariant{
				{
					// Attaching a cloud credential to a VCS inventory (#1320).
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/inventories"), ansibleVCSInventoryDocument(t, w))
						return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id,
							related(document("ansible-inventories", map[string]any{}), "credential", "ansible-credentials", ansibleAWSCredential(t, w)))
					},
				},
				{
					// Giving a VCS inventory the connection it reads its file through.
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/inventories"), ansibleVCSInventoryDocument(t, w))
						return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/inventories/"+id,
							related(document("ansible-inventories", map[string]any{}), "vcs-connection", "vcs-connections", ansibleVCSConnection(t, w)))
					},
				},
			},
		},
		writeCase{
			// An inventory of the case's own: the seeded one is named by job templates and jobs,
			// and the server refuses to delete an inventory anything still refers to.
			route: "DELETE /api/v2/ansible/inventories/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/inventories"),
					document("ansible-inventories", map[string]any{"name": "golden-write-doomed"}))
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/inventories/"+id, nil)
			},
		},
		writeCase{
			// A constructed inventory, which rebuilds from its inputs: the sync is queued and the
			// answer does not wait for it. The other kind that syncs, a VCS inventory, needs a
			// connection to a provider, and the seed has none.
			route: "POST /api/v2/ansible/inventories/:id/actions/sync",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/inventories"),
					document("ansible-inventories", map[string]any{
						"name":                "golden-write-constructed",
						"inventory-type":      "constructed",
						"input-inventory-ids": []string{w.id("inventories")},
					}))
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/inventories/"+id+"/actions/sync", nil)
			},
		},
		writeCase{
			// Queue-backed like a template launch: the command becomes a job.
			route: "POST /api/v2/ansible/inventories/:id/actions/run-command",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/actions/run-command"),
					document("ansible-jobs", map[string]any{
						"module":         "shell",
						"module-args":    "uptime",
						"limit":          "webservers",
						"credential-id":  w.id("credentials"),
						"forks":          10,
						"verbosity":      1,
						"become-enabled": true,
						"check-mode":     true,
						"diff-mode":      true,
					}))
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/inventories/:id/hosts",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/hosts"),
					document("ansible-hosts", map[string]any{
						"name":        "web-02.demo.internal",
						"description": "Recorded by the golden write harness",
						"hostname":    "10.0.1.12",
						"port":        22,
						"variables":   map[string]any{"ansible_user": "deploy", "http_port": 8080},
						"enabled":     true,
					}))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/hosts/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/hosts/:id"),
					document("ansible-hosts", map[string]any{
						"description": "Updated by the golden write harness",
						"hostname":    "10.0.1.21",
						"port":        2222,
						"variables":   map[string]any{"ansible_user": "deploy"},
						"enabled":     false,
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/hosts/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/hosts/:id"), nil)
			},
		},
		writeCase{
			// The seeded host and the seeded group are in the same inventory, which is the one
			// thing a membership needs.
			route: "POST /api/v2/ansible/hosts/:id/groups/:group_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/hosts/:id/groups/:group_id"), nil)
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/hosts/:id/groups/:group_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				membership := w.path("/api/v2/ansible/hosts/:id/groups/:group_id")
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, membership, nil))
				return w.jsonRequest(t, http.MethodDelete, membership, nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/inventories/:id/groups",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/groups"), related(
					document("ansible-groups", map[string]any{
						"name":        "webservers-eu",
						"description": "Recorded by the golden write harness",
						"variables":   map[string]any{"region": "eu-west-1"},
					}),
					"parent", "ansible-groups", w.id("groups")))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/groups/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/groups/:id"),
					document("ansible-groups", map[string]any{
						"description": "Updated by the golden write harness",
						"variables":   map[string]any{"http_port": 8080, "max_clients": 200},
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/groups/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/groups/:id"), nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/inventories/:id/sources",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventories/:id/sources"),
					document("inventory-sources", map[string]any{
						"name":                 "aws-eu-central-1",
						"description":          "Recorded by the golden write harness",
						"source-type":          "aws",
						"credential-id":        ansibleAWSCredential(t, w),
						"config":               map[string]any{"regions": []string{"eu-central-1"}},
						"update-on-launch":     true,
						"update-cache-timeout": 300,
						"overwrite":            true,
						"group-by-region":      true,
						"group-by-tag":         "Environment",
						"hostname-var":         "private_ip",
						"enabled-var":          "state.name",
						"enabled-value":        "running",
					}))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/inventory-sources/:source_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/inventory-sources/:source_id"),
					document("inventory-sources", map[string]any{
						"description":                "Updated by the golden write harness",
						"run-image-id":               goldenRunImage(t, w, "ansible"),
						"config":                     map[string]any{"regions": []string{"eu-west-1", "eu-central-1"}},
						"update-cache-timeout":       600,
						"overwrite-vars":             true,
						"group-by-availability-zone": true,
						"verbosity":                  1,
						"enabled-var":                "state.name",
						"enabled-value":              "running",
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/inventory-sources/:source_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/inventory-sources/:source_id"), nil)
			},
		},
		writeCase{
			// Queue-backed: the sync is handed to a runner and the answer does not wait for it,
			// so the cloud account the source names is never reached from here.
			route: "POST /api/v2/ansible/inventory-sources/:source_id/actions/sync",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/inventory-sources/:source_id/actions/sync"), nil)
			},
		},
	)
}

// Write cases for the Ansible credentials. Every secret a credential carries arrives in the
// request body and none is returned: the response says only which ones are set.
func init() {
	registerWriteCases(
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/credentials",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credentials"), related(
					document("ansible-credentials", map[string]any{
						"name":            "golden-write-ssh",
						"description":     "Recorded by the golden write harness",
						"credential-type": "ssh",
						"username":        "deploy",
						"ssh-private-key": ansiblePrivateKey(t, "golden-write-passphrase"),
						"ssh-passphrase":  "golden-write-passphrase",
						"become-password": "golden-write-become",
						"ssh-port":        2222,
						"ssh-become-user": "oracle",
						"become-method":   "su",
					}),
					"project", "projects", w.id("projects")))
			},
			requestSecrets: []string{
				"data.attributes.ssh-private-key",
				"data.attributes.ssh-passphrase",
				"data.attributes.become-password",
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/credentials/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/credentials/:id"),
					document("ansible-credentials", map[string]any{
						"description":     "Updated by the golden write harness",
						"username":        "ansible",
						"password":        "golden-write-password",
						"ssh-port":        2200,
						"ssh-become-user": "admin",
						"become-method":   "sudo",
					}))
			},
			requestSecrets: []string{"data.attributes.password"},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/credentials/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/credentials/:id"), nil)
			},
		},
	)
}

// Write cases for the credential types an organization defines (#991).
func init() {
	registerWriteCases(
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/credential-types",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/credential-types"),
					document("ansible-credential-types", map[string]any{
						"name":        "golden-write-type",
						"description": "Recorded by the golden write harness",
						"inputs": map[string]any{
							"fields": []any{
								map[string]any{"id": "username", "label": "Username", "type": "string"},
								map[string]any{"id": "password", "label": "Password", "type": "string", "secret": true},
							},
							"required": []any{"username", "password"},
						},
						"injectors": map[string]any{
							"env":        map[string]any{"THIRD_PARTY_USER": "{{ username }}"},
							"extra_vars": map[string]any{"third_party_password": "{{ password }}"},
						},
					}))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/credential-types/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/credential-types/:id"),
					document("ansible-credential-types", map[string]any{
						"description": "Updated by the golden write harness",
						"injectors":   map[string]any{"env": map[string]any{"MONITORING_TOKEN": "{{ token }}"}},
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/credential-types/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				// The seeded type is in use, so this deletes one of its own.
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/credential-types"),
					document("ansible-credential-types", map[string]any{"name": "golden-unused-type"}))
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/credential-types/"+id, nil)
			},
		},
	)
}

// ansiblePlaybookRepository is the repository the playbook cases name. Nothing clones it: a
// playbook's sync is queued for a runner and the recorder has none.
const ansiblePlaybookRepository = "stackweaver-demo/ansible-playbooks"

// ansiblePlaybookDocument is a playbook kept in a repository behind the given VCS connection.
func ansiblePlaybookDocument(w *writeRun, name, connectionID string) map[string]any {
	return related(related(
		document("ansible-playbooks", map[string]any{
			"name":           name,
			"description":    "Recorded by the golden write harness",
			"vcs-repository": ansiblePlaybookRepository,
			"vcs-branch":     "main",
			"playbook-path":  "playbooks/site.yml",
			"source-mode":    "fresh",

			"update-cache-timeout": 300,
		}),
		"project", "projects", w.id("projects")),
		"vcs-connection", "vcs-connections", connectionID)
}

// Write cases for the Ansible playbooks.
//
// A playbook lives in a repository, so most of these need a VCS connection, and none of them
// needs the provider behind it: registering a playbook and asking for a sync both store a row,
// queue the clone for a runner and answer.
func init() {
	registerWriteCases(
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/playbooks",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/playbooks"),
					ansiblePlaybookDocument(w, "golden-write-playbook", ansibleVCSConnection(t, w)))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/playbooks/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/playbooks/:id"),
					document("ansible-playbooks", map[string]any{
						"description":   "Updated by the golden write harness",
						"vcs-branch":    "release",
						"playbook-path": "playbooks/deploy-app.yml",
						"source-mode":   "cached",

						"update-cache-timeout": 0,
					}))
			},
		},
		writeCase{
			// A playbook of the case's own: every seeded one is named by a job template, and the
			// server refuses to delete a playbook a job template uses.
			route: "DELETE /api/v2/ansible/playbooks/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/playbooks"),
					document("ansible-playbooks", map[string]any{"name": "golden-write-doomed", "playbook-path": "site.yml"}))
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/playbooks/"+id, nil)
			},
		},
		writeCase{
			// The seeded playbooks have no repository behind them, and a sync refuses one that
			// has none.
			route: "POST /api/v2/ansible/playbooks/:id/actions/sync",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/playbooks"),
					ansiblePlaybookDocument(w, "golden-write-synced", ansibleVCSConnection(t, w)))
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/playbooks/"+id+"/actions/sync", nil)
			},
		},
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/playbooks/actions/bulk-import",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/playbooks/actions/bulk-import"),
					document("ansible-playbooks", map[string]any{
						"project-id":        w.id("projects"),
						"vcs-connection-id": ansibleVCSConnection(t, w),
						"repository":        ansiblePlaybookRepository,
						"branch":            "main",
						"source-mode":       "cached",
						"playbooks": []map[string]any{
							{"path": "playbooks/webservers.yml", "name": "golden-write-webservers"},
							{"path": "playbooks/databases.yml", "name": "golden-write-databases"},
						},
					}))
			},
		},
		writeCase{
			// Nothing is registered for the path yet, so this records the creating answer, 201.
			// A second call with the same body answers 200 with the same playbook.
			route: "POST /api/v2/organizations/:name/ansible/playbooks/actions/find-or-create",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/playbooks/actions/find-or-create"),
					document("ansible-playbooks", map[string]any{
						"project-id":        w.id("projects"),
						"vcs-connection-id": ansibleVCSConnection(t, w),
						"repository":        ansiblePlaybookRepository,
						"branch":            "main",
						"path":              "playbooks/hardening.yml",
						"name":              "golden-write-hardening",
						"source-mode":       "fresh",
					}))
			},
		},
	)
}

// ansibleProject is the project the seeded playbooks, templates and jobs live in. It is not the
// project a path resolves to: the seed hangs them off its first workspace's project, and a job
// runs only in the project of its playbook.
func ansibleProject(t *testing.T, w *writeRun) string {
	t.Helper()
	var id string
	if err := w.db.Raw("SELECT project_id::text FROM ansible_playbooks WHERE id = ?", w.id("playbooks")).Scan(&id).Error; err != nil || id == "" {
		t.Fatalf("read the seeded playbook's project: %v", err)
	}
	return id
}

// ansiblePrompts lets a launch set its own values on every job template and workflow of the case's
// copy of the database, so the case can send them.
func ansiblePrompts(t *testing.T, w *writeRun) {
	t.Helper()
	for _, statement := range []string{
		"UPDATE ansible_job_templates SET ask_variables_on_launch = true, ask_limit_on_launch = true, ask_tags_on_launch = true, ask_skip_tags_on_launch = true",
		"UPDATE ansible_workflows SET ask_variables_on_launch = true",
	} {
		if err := w.db.Exec(statement).Error; err != nil {
			t.Fatalf("turning the launch prompts on: %v", err)
		}
	}
}

// ansibleGraphDocument is the seeded workflow as it was read with one new step behind another.
func ansibleGraphDocument(t *testing.T, w *writeRun, gate map[string]any) map[string]any {
	t.Helper()
	ansiblePrompts(t, w)
	data, _ := w.mustSend(t, w.jsonRequest(t, http.MethodGet, w.path("/api/v2/ansible/workflows/:id"), nil))["data"].(map[string]any)
	attributes, _ := data["attributes"].(map[string]any)
	relationships, _ := data["relationships"].(map[string]any)
	list := func(name string) []any {
		relationship, _ := relationships[name].(map[string]any)
		data, _ := relationship["data"].([]any)
		// The steps and links come back in the order of their times and random ids, which a recording cannot hold.
		slices.SortFunc(data, func(a, b any) int {
			return strings.Compare(mustJSON(t, normaliseRequest(a)), mustJSON(t, normaliseRequest(b)))
		})
		return data
	}
	if len(list("nodes")) == 0 {
		t.Fatalf("the seeded workflow should have steps: %v", relationships)
	}
	return map[string]any{"data": map[string]any{
		"type": "ansible-workflows", "id": w.id("workflows"),
		"attributes": map[string]any{"graph-revision": attributes["graph-revision"]},
		"relationships": map[string]any{
			"nodes": map[string]any{"data": append(list("nodes"), map[string]any{
				"type": "ansible-workflow-nodes", "lid": "gate",
				"attributes": gate,
			})},
			"edges": map[string]any{"data": append(list("edges"), map[string]any{
				"type":       "ansible-workflow-edges",
				"attributes": map[string]any{"condition": "on_success"},
				"relationships": map[string]any{
					"source-node": map[string]any{"data": map[string]any{"type": "ansible-workflow-nodes", "id": ansibleSeededNode(t, w)}},
					"target-node": map[string]any{"data": map[string]any{"type": "ansible-workflow-nodes", "lid": "gate"}},
				},
			})},
		},
	}}
}

// ansibleLaunched launches the seeded job template and returns the job, which stays pending:
// the recorder has a queue and no runner.
func ansibleLaunched(t *testing.T, w *writeRun) string {
	t.Helper()
	return dataID(t, w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/launch"), nil)))
}

// Write cases for the Ansible job templates, their variables and credentials, and jobs.
func init() {
	registerWriteCases(
		writeCase{
			route: "POST /api/v2/organizations/:name/ansible/job-templates",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := document("ansible-job-templates", map[string]any{
					"name":            "golden-write-template",
					"description":     "Recorded by the golden write harness",
					"extra-vars":      map[string]any{"app_version": "1.4.2", "rolling_update": true},
					"limit":           "webservers",
					"tags":            "deploy,config",
					"skip-tags":       "slow",
					"verbosity":       1,
					"forks":           10,
					"become-enabled":  true,
					"diff-mode":       true,
					"timeout-seconds": 3600,
					"retention-days":  30,
					"job-slice-count": 2,
				})
				related(doc, "project", "projects", ansibleProject(t, w))
				related(doc, "playbook", "ansible-playbooks", w.id("playbooks"))
				related(doc, "inventory", "ansible-inventories", w.id("inventories"))
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/job-templates"),
					ansibleRelatedMany(doc, "credentials", "ansible-credentials", w.id("credentials")))
			},
		},
		writeCase{
			// Switching provisioning callbacks on makes the server generate the template's host
			// config key, which it returns with the template from then on.
			route: "PATCH /api/v2/ansible/job-templates/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := ansibleRelatedMany(
					document("ansible-job-templates", map[string]any{
						"description":         "Updated by the golden write harness",
						"extra-vars":          map[string]any{"compliance_profile": "cis-level-1"},
						"limit":               "webservers",
						"forks":               20,
						"timeout-seconds":     1800,
						"run-image-id":        goldenRunImage(t, w, "ansible"),
						"identity-binding-id": w.id("identity-bindings"),
						"allow-simultaneous":  true,
						"allow-callbacks":     true,
					}),
					"credentials", "ansible-credentials", w.id("credentials"))
				// The template runs on the pool that offers the binding it selects (#933, D8).
				doc["data"].(map[string]any)["relationships"].(map[string]any)["agent-pool"] = map[string]any{
					"data": map[string]any{"type": "agent-pools", "id": goldenBindingPool(t, w)},
				}
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/job-templates/:id"), doc)
			},
			responseSecrets: []string{"data.attributes.host-config-key"},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/job-templates/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/job-templates/:id"), nil)
			},
		},
		writeCase{
			// Queue-backed: a launch enqueues a job, so this fails without a Redis behind the
			// router. The body is optional; the case sends one so the document shows what a
			// launch may override.
			route: "POST /api/v2/ansible/job-templates/:id/launch",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/launch"),
					document("ansible-jobs", map[string]any{"limit": "web", "extra-vars": map[string]any{"release": "1.4.2"}}))
			},
		},
		writeCase{
			// A provisioning callback is not an authenticated call. A host that has just been
			// provisioned sends the template's host config key and is recognised by its address,
			// which has to be a host of the template's inventory: the request comes from the
			// seeded host's address and carries no token.
			route: "POST /api/v2/ansible/job-templates/:id/callback",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return ansibleCallback(t, w).json(t)
			},
			// The same host calling again while its job is unfinished, now with a form body and with
			// a body it calls plain JSON.
			responseVariants: []writeResponseVariant{{
				prepare: func(t *testing.T, w *writeRun) *http.Request {
					callback := ansibleCallback(t, w)
					w.mustSend(t, callback.json(t))
					return callback.form()
				},
			}, {
				prepare: func(t *testing.T, w *writeRun) *http.Request {
					callback := ansibleCallback(t, w)
					w.mustSend(t, callback.json(t))
					req := callback.json(t)
					req.Header.Set("Content-Type", "application/json")
					return req
				},
			}},
			requestSecrets: []string{"host_config_key"},
		},
		writeCase{
			route: "POST /api/v2/ansible/job-templates/:id/credentials",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/credentials"),
					map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": w.id("credentials")}})
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/job-templates/:id/credentials/:credential_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/credentials"),
					map[string]any{"data": map[string]any{"type": "ansible-credentials", "id": w.id("credentials")}}))
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/job-templates/:id/credentials/:credential_id"), nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/job-templates/:id/vars",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/job-templates/:id/vars"),
					document("vars", map[string]any{
						"key":         "app_version",
						"value":       "1.4.2",
						"description": "Recorded by the golden write harness",
						"category":    "env",
						"sensitive":   false,
					}))
			},
		},
		writeCase{
			// The seed gives no template a variable, so the case makes the one it changes.
			route: "PATCH /api/v2/ansible/job-templates/:id/vars/:variable_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				vars := w.path("/api/v2/ansible/job-templates/:id/vars")
				id := ansibleCreated(t, w, vars, document("vars", map[string]any{"key": "app_version", "value": "1.4.2"}))
				return w.jsonRequest(t, http.MethodPatch, vars+"/"+id,
					document("vars", map[string]any{
						"key":         "app_version",
						"value":       "1.5.0",
						"description": "Updated by the golden write harness",
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/job-templates/:id/vars/:variable_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				vars := w.path("/api/v2/ansible/job-templates/:id/vars")
				id := ansibleCreated(t, w, vars, document("vars", map[string]any{"key": "app_version", "value": "1.4.2"}))
				return w.jsonRequest(t, http.MethodDelete, vars+"/"+id, nil)
			},
		},
		writeCase{
			// A job launched without a template: the playbook, the inventory and the credentials
			// arrive in the body.
			route: "POST /api/v2/organizations/:name/ansible/jobs",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				doc := document("ansible-jobs", map[string]any{
					"name":           "golden-write-job",
					"job-type":       "check",
					"extra-vars":     map[string]any{"release": "1.4.2"},
					"limit":          "webservers",
					"tags":           "deploy",
					"verbosity":      1,
					"forks":          10,
					"become-enabled": true,
					"diff-mode":      true,
				})
				related(doc, "project", "projects", ansibleProject(t, w))
				related(doc, "playbook", "ansible-playbooks", w.id("playbooks"))
				related(doc, "inventory", "ansible-inventories", w.id("inventories"))
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/jobs"),
					ansibleRelatedMany(doc, "credentials", "ansible-credentials", w.id("credentials")))
			},
		},
		writeCase{
			// A job can be canceled while it is pending or running, and every seeded job the
			// path resolves to has finished: the case cancels one it has just launched.
			route: "POST /api/v2/ansible/jobs/:id/actions/cancel",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/jobs/"+ansibleLaunched(t, w)+"/actions/cancel", nil)
			},
		},
		writeCase{
			// A relaunch repeats the job's playbook, and the seeded jobs were written straight to
			// the table without one: the case relaunches a job it has launched itself.
			route: "POST /api/v2/ansible/jobs/:id/actions/relaunch",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/jobs/"+ansibleLaunched(t, w)+"/actions/relaunch", nil)
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/jobs/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/jobs/:id"), nil)
			},
		},
	)
}

// Write cases for the Ansible schedules. The seeded ones are disabled, so that no scheduler ever
// starts a job from a fixture.
func init() {
	registerWriteCases(
		writeCase{
			// One document shape for four kinds of schedule: schedule-type says which of
			// job-template-id, inventory-source-id, playbook-id and workflow-id it needs.
			route: "POST /api/v2/organizations/:name/ansible/schedules",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/schedules"),
					document("schedules", map[string]any{
						"name":            "golden-write-schedule",
						"description":     "Recorded by the golden write harness",
						"status":          "enabled",
						"schedule-type":   "job_template",
						"job-template-id": w.id("job-templates"),
						"cron-expression": "30 3 * * 1-5",
						"timezone":        "Europe/Brussels",
						"start-date-time": "2027-01-01T00:00:00Z",
						"end-date-time":   "2027-12-31T23:59:59Z",
						"config":          map[string]any{"extra_vars": map[string]any{"compliance_profile": "cis-level-1"}},
					}))
			},
			responseVariants: []writeResponseVariant{
				{
					// An inventory_sync schedule names a VCS inventory whose file has synced once
					// (#1112), and takes no other target.
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/schedules"),
							document("schedules", map[string]any{
								"name":            "golden-write-inventory-sync",
								"description":     "Recorded by the golden write harness",
								"schedule-type":   "inventory_sync",
								"inventory-id":    ansibleSyncedVCSInventory(t, w),
								"cron-expression": "0 * * * *",
								"timezone":        "Europe/Brussels",
							}))
					},
				},
			},
		},
		writeCase{
			// Like the create, an update is a schedules document; an omitted attribute is left as it is.
			route: "PATCH /api/v2/ansible/schedules/:schedule_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/schedules/:schedule_id"),
					document("schedules", map[string]any{
						"name":            "nightly-patch-baseline",
						"description":     "Updated by the golden write harness",
						"cron-expression": "15 1 * * *",
						"timezone":        "Europe/Brussels",
						"config":          map[string]any{"extra_vars": map[string]any{"reboot": false}},
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/schedules/:schedule_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/schedules/:schedule_id"), nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/schedules/:schedule_id/actions/enable",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/schedules/:schedule_id/actions/enable"), nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/schedules/:schedule_id/actions/disable",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/schedules/:schedule_id/actions/enable"), nil))
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/schedules/:schedule_id/actions/disable"), nil)
			},
		},
		writeCase{
			// Queue-backed: running a job-template schedule launches its template. The answer lists the
			// schedule's recent runs with an occurrence it skipped, which has a reason.
			route: "POST /api/v2/ansible/schedules/:schedule_id/actions/run-now",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				due := time.Now().Add(-time.Hour)
				if err := repository.RecordScheduleSkip(w.db, models.AnsibleScheduleSkip{
					ScheduleID: uuid.MustParse(w.id("schedules")), ScheduledFor: due, SkippedAt: due, Reason: models.ScheduleSkipPreviousQueued,
				}); err != nil {
					t.Fatalf("record a skipped occurrence: %v", err)
				}
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/schedules/:schedule_id/actions/run-now"), nil)
			},
			responseVariants: []writeResponseVariant{
				{
					// An inventory_sync schedule whose inventory lost its path since: the run requests no
					// sync and the answer carries the reason (#1112).
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						inv := ansibleSyncedVCSInventory(t, w)
						id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/schedules"), document("schedules", map[string]any{
							"name": "golden-write-inventory-sync", "schedule-type": "inventory_sync", "inventory-id": inv,
							"cron-expression": "0 * * * *", "timezone": "Europe/Brussels",
						}))
						if err := w.db.Model(&models.AnsibleInventory{}).Where("id = ?", inv).Update("inventory_path", "").Error; err != nil {
							t.Fatalf("clear the inventory's path: %v", err)
						}
						return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/schedules/"+id+"/actions/run-now", nil)
					},
				},
				{
					// A workflow schedule: the answer names the workflow run that Run now started.
					prepare: func(t *testing.T, w *writeRun) *http.Request {
						id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/schedules"), document("schedules", map[string]any{
							"name": "golden-write-workflow-schedule", "schedule-type": "workflow", "workflow-id": ansibleGatedWorkflow(t, w),
							"cron-expression": "0 * * * *", "timezone": "Europe/Brussels",
						}))
						return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/schedules/"+id+"/actions/run-now", nil)
					},
				},
			},
		},
	)
}

// ansibleSeededNode is the one node of the seeded workflow. Nodes and edges are not a family a
// path resolves, so the cases look them up or make them.
func ansibleSeededNode(t *testing.T, w *writeRun) string {
	t.Helper()
	var id string
	if err := w.db.Raw("SELECT id::text FROM ansible_workflow_nodes WHERE workflow_id = ? ORDER BY identifier LIMIT 1", w.id("workflows")).Scan(&id).Error; err != nil || id == "" {
		t.Fatalf("read the seeded workflow's node: %v", err)
	}
	return id
}

// ansibleVerifyNode adds a second job-template node to the seeded workflow, for an edge to end at.
func ansibleVerifyNode(t *testing.T, w *writeRun) string {
	t.Helper()
	return ansibleCreated(t, w, w.path("/api/v2/ansible/workflows/:id/nodes"), related(
		document("ansible-workflow-nodes", map[string]any{"node-type": "job_template", "identifier": "verify"}),
		"job-template", "ansible-job-templates", w.id("job-templates")))
}

// ansibleEdgeDocument joins two nodes of a workflow.
func ansibleEdgeDocument(source, target string) map[string]any {
	return related(related(
		document("ansible-workflow-edges", map[string]any{"condition": "on_success"}),
		"source-node", "ansible-workflow-nodes", source),
		"target-node", "ansible-workflow-nodes", target)
}

// ansibleGatedWorkflow creates a workflow whose only node is an approval gate.
func ansibleGatedWorkflow(t *testing.T, w *writeRun) string {
	t.Helper()
	workflow := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/workflows"), related(
		document("ansible-workflows", map[string]any{"name": "golden-write-gated"}),
		"project", "projects", ansibleProject(t, w)))
	ansibleCreated(t, w, "/api/v2/ansible/workflows/"+workflow+"/nodes",
		document("ansible-workflow-nodes", map[string]any{
			"node-type":        "approval",
			"identifier":       "approve-rollout",
			"approval-message": "Approve the production rollout",
		}))
	return workflow
}

// ansibleGatedRun launches a gated workflow and returns the run.
func ansibleGatedRun(t *testing.T, w *writeRun) string {
	t.Helper()
	workflow := ansibleGatedWorkflow(t, w)
	return ansibleCreated(t, w, "/api/v2/ansible/workflows/"+workflow+"/launch", document("ansible-workflow-jobs", nil))
}

// ansibleAwaitingApproval launches a gated workflow and returns its node's run, which waits for a
// decision from the moment the workflow starts.
func ansibleAwaitingApproval(t *testing.T, w *writeRun) string {
	t.Helper()
	run := ansibleGatedRun(t, w)
	detail := w.mustSend(t, w.jsonRequest(t, http.MethodGet, "/api/v2/ansible/workflow-jobs/"+run, nil))
	included, _ := detail["included"].([]any)
	if len(included) != 1 {
		t.Fatalf("a launched one-node workflow should have one node run: %v", detail)
	}
	nodeRun, _ := included[0].(map[string]any)
	id, _ := nodeRun["id"].(string)
	if id == "" {
		t.Fatalf("the node run has no id: %v", detail)
	}
	return id
}

// Write cases for the Ansible workflows, their nodes and edges, and the approval decisions on a
// running workflow.
func init() {
	registerWriteCases(
		writeCase{
			// extra-vars is a JSON object travelling as a string, here and on a node.
			route: "POST /api/v2/organizations/:name/ansible/workflows",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/workflows"), related(related(
					document("ansible-workflows", map[string]any{
						"name":                    "golden-write-workflow",
						"description":             "Recorded by the golden write harness",
						"allow-simultaneous":      true,
						"ask-variables-on-launch": true,
						"ask-limit-on-launch":     true,
						"extra-vars":              `{"environment":"staging"}`,
						"limit":                   "webservers",
					}),
					"project", "projects", ansibleProject(t, w)),
					"inventory", "ansible-inventories", w.id("inventories")))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/workflows/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/workflows/:id"),
					document("ansible-workflows", map[string]any{
						"description":             "Updated by the golden write harness",
						"allow-simultaneous":      true,
						"ask-inventory-on-launch": true,
						"extra-vars":              `{"environment":"production","canary":true}`,
						"limit":                   "webservers",
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/workflows/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, w.path("/api/v2/ansible/workflows/:id"), nil)
			},
		},
		writeCase{
			// Queue-backed: a launch starts the workflow's root nodes, and the seeded one's is a
			// job template. The body is optional.
			route: "POST /api/v2/ansible/workflows/:id/launch",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/workflows/:id/launch"),
					document("ansible-workflow-jobs", map[string]any{"extra-vars": map[string]any{"release": "1.4.2", "canary": true}}))
			},
		},
		writeCase{
			// The whole graph over the version that was read: the seeded steps, and a new one after the first.
			route: "PUT /api/v2/ansible/workflows/:id/graph",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPut, w.path("/api/v2/ansible/workflows/:id/graph"), ansibleGraphDocument(t, w, map[string]any{
					"node-type": "approval", "identifier": "gate", "approval-message": "Continue?", "approval-timeout": 3600,
				}))
			},
		},
		writeCase{
			// node-type decides which relationships mean anything: a job_template node names a
			// job template, an approval node names nothing and carries the approval members.
			route: "POST /api/v2/ansible/workflows/:id/nodes",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				const verbosity = 1
				if err := w.db.Exec("UPDATE ansible_job_templates SET verbosity = ? WHERE id = ?", verbosity, w.id("job-templates")).Error; err != nil {
					t.Fatalf("setting template verbosity: %v", err)
				}
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/workflows/:id/nodes"), related(related(
					document("ansible-workflow-nodes", map[string]any{
						"node-type":                 "job_template",
						"identifier":                "verify",
						"position-x":                320,
						"position-y":                120,
						"extra-vars":                `{"smoke_tests":true}`,
						"limit":                     "webservers",
						"tags":                      "verify",
						"verbosity":                 verbosity,
						"all-parents-must-converge": true,
					}),
					"job-template", "ansible-job-templates", w.id("job-templates")),
					"inventory", "ansible-inventories", w.id("inventories")))
			},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/workflow-nodes/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				ansiblePrompts(t, w)
				const verbosity = 2
				node := ansibleSeededNode(t, w)
				// The node's own template: the seed has more than one.
				if err := w.db.Exec("UPDATE ansible_job_templates SET verbosity = ? WHERE id = (SELECT job_template_id FROM ansible_workflow_nodes WHERE id = ?)", verbosity, node).Error; err != nil {
					t.Fatalf("setting template verbosity: %v", err)
				}
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/workflow-nodes/"+node,
					document("ansible-workflow-nodes", map[string]any{
						"position-x": 80,
						"position-y": 120,
						"extra-vars": `{"reboot":false}`,
						"limit":      "webservers",
						"skip-tags":  "slow",
						"verbosity":  verbosity,
					}))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/workflow-nodes/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/workflow-nodes/"+ansibleSeededNode(t, w), nil)
			},
		},
		writeCase{
			// The seeded workflow has one node, and an edge needs two.
			route: "POST /api/v2/ansible/workflows/:id/edges",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/ansible/workflows/:id/edges"),
					ansibleEdgeDocument(ansibleSeededNode(t, w), ansibleVerifyNode(t, w)))
			},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/workflow-edges/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleCreated(t, w, w.path("/api/v2/ansible/workflows/:id/edges"),
					ansibleEdgeDocument(ansibleSeededNode(t, w), ansibleVerifyNode(t, w)))
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/workflow-edges/"+id, nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/cancel",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-jobs/"+ansibleGatedRun(t, w)+"/actions/cancel", nil)
			},
		},
		writeCase{
			// The original run has to have ended, which a cancel does at once to a gated run.
			route: "POST /api/v2/ansible/workflow-jobs/:id/actions/relaunch",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				run := "/api/v2/ansible/workflow-jobs/" + ansibleGatedRun(t, w)
				w.mustSend(t, w.jsonRequest(t, http.MethodPost, run+"/actions/cancel", nil))
				return w.jsonRequest(t, http.MethodPost, run+"/actions/relaunch", nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/workflow-node-jobs/:id/approve",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-node-jobs/"+ansibleAwaitingApproval(t, w)+"/approve", nil)
			},
		},
		writeCase{
			route: "POST /api/v2/ansible/workflow-node-jobs/:id/deny",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/workflow-node-jobs/"+ansibleAwaitingApproval(t, w)+"/deny", nil)
			},
		},
	)
}

// ansibleWebhookTemplate creates a webhook notification template that delivers to url and
// returns its identifier. The seed has no notification templates.
func ansibleWebhookTemplate(t *testing.T, w *writeRun, url string) string {
	t.Helper()
	return ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/notification-templates"),
		document("ansible-notification-templates", map[string]any{"name": "golden-write-webhook", "notification-type": "webhook", "config": map[string]any{"url": url}}))
}

// Write cases for the Ansible notification templates and their attachments.
func init() {
	registerErrorCases(errorCase{
		route:   "PATCH /api/v2/ansible/notification-templates/:id",
		name:    "secret-required",
		summary: "The change sends the channel's messages to another address, as another user or with less protection, and does not carry the secret.",
		status:  http.StatusUnprocessableEntity,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			id := ansibleCreated(t, w, w.path("/api/v2/organizations/:name/ansible/notification-templates"),
				document("ansible-notification-templates", map[string]any{
					"name": "golden-write-webhook", "notification-type": "webhook",
					"config": map[string]any{"url": "https://hooks.example.com/stackweaver/deploys"},
					"secret": "golden-write-webhook-password",
				}))
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/notification-templates/"+id,
				document("ansible-notification-templates", map[string]any{
					"config": map[string]any{"url": "https://hooks.example.com/stackweaver/releases"},
				}))
		},
	}, errorCase{
		route:   "PATCH /api/v2/ansible/notification-templates/:id",
		name:    "config-unreadable",
		summary: "The config has a value of the wrong type, or gives a setting more than once.",
		status:  http.StatusBadRequest,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			id := ansibleWebhookTemplate(t, w, "https://hooks.example.com/stackweaver/deploys")
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/notification-templates/"+id,
				document("ansible-notification-templates", map[string]any{
					"config": map[string]any{"url": "https://hooks.example.com/stackweaver/deploys", "headers": map[string]any{"X-Source": 123}},
				}))
		},
	}, errorCase{
		route:   "POST /api/v2/organizations/:name/ansible/notification-templates",
		name:    "config-unreadable",
		summary: "The config has a value of the wrong type, or gives a setting more than once.",
		status:  http.StatusBadRequest,
		prepare: func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/notification-templates"),
				document("ansible-notification-templates", map[string]any{
					"name": "golden-write-unreadable", "notification-type": "email",
					"config": map[string]any{"host": "smtp.example.com", "port": "587"},
				}))
		},
	})
	registerWriteCases(
		writeCase{
			// notification-type is webhook, email or teams, and config holds that channel's settings. The
			// secret is the channel's password and is never returned. A webhook sends it as HTTP
			// basic auth together with config.username.
			route: "POST /api/v2/organizations/:name/ansible/notification-templates",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/notification-templates"),
					document("ansible-notification-templates", map[string]any{
						"name":              "golden-write-deploy-hook",
						"description":       "Recorded by the golden write harness",
						"notification-type": "webhook",
						"config": map[string]any{
							"url":      "https://hooks.example.com/stackweaver/deploys",
							"method":   "POST",
							"headers":  map[string]any{"X-Source": "stackweaver"},
							"username": "stackweaver",
						},
						"secret": "golden-write-webhook-password",
					}))
			},
			requestSecrets: []string{"data.attributes.secret"},
		},
		writeCase{
			route: "PATCH /api/v2/ansible/notification-templates/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleWebhookTemplate(t, w, "https://hooks.example.com/stackweaver/deploys")
				return w.jsonRequest(t, http.MethodPatch, "/api/v2/ansible/notification-templates/"+id,
					document("ansible-notification-templates", map[string]any{
						"name":        "golden-write-webhook",
						"description": "Updated by the golden write harness",
						"config": map[string]any{
							"url":             "https://hooks.example.com/stackweaver/releases",
							"method":          "PUT",
							"username":        "stackweaver",
							"skip_tls_verify": false,
						},
						"secret": "golden-write-rotated-password",
					}))
			},
			requestSecrets: []string{"data.attributes.secret"},
		},
		writeCase{
			route: "DELETE /api/v2/ansible/notification-templates/:id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				id := ansibleWebhookTemplate(t, w, "https://hooks.example.com/stackweaver/deploys")
				return w.jsonRequest(t, http.MethodDelete, "/api/v2/ansible/notification-templates/"+id, nil)
			},
		},
		writeCase{
			// A test send succeeds only when the channel accepted the message, and a webhook
			// channel is whatever URL its template names. This one names a listener the case
			// starts on this machine, so the delivery is real and goes nowhere else.
			route: "POST /api/v2/ansible/notification-templates/:id/test",
			// The server refuses to deliver to a loopback or private address unless it was
			// started with this, and the listener is on loopback.
			env: map[string]string{"STACKWEAVER_ANSIBLE_NOTIFICATIONS_ALLOW_PRIVATE": "true"},
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				receiver := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
					rw.WriteHeader(http.StatusNoContent)
				}))
				t.Cleanup(receiver.Close)
				id := ansibleWebhookTemplate(t, w, receiver.URL)
				return w.jsonRequest(t, http.MethodPost, "/api/v2/ansible/notification-templates/"+id+"/test", nil)
			},
		},
		writeCase{
			// An attachment hangs a template on exactly one of a job template and a workflow:
			// the job-template or the workflow relationship, never both.
			route: "POST /api/v2/organizations/:name/ansible/notification-attachments",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/ansible/notification-attachments"),
					related(related(document("ansible-notification-attachments", map[string]any{
						"on-started": true,
						"on-success": false,
						"on-failure": true,
					}), "notification-template", "ansible-notification-templates", ansibleWebhookTemplate(t, w, "https://hooks.example.com/stackweaver/deploys")),
						"job-template", "ansible-job-templates", w.id("job-templates")))
			},
		},
		writeCase{
			route: "DELETE /api/v2/organizations/:name/ansible/notification-attachments/:attachment_id",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				attachments := w.path("/api/v2/organizations/:name/ansible/notification-attachments")
				id := ansibleCreated(t, w, attachments, related(related(document("ansible-notification-attachments", nil),
					"notification-template", "ansible-notification-templates", ansibleWebhookTemplate(t, w, "https://hooks.example.com/stackweaver/deploys")),
					"workflow", "ansible-workflows", w.id("workflows")))
				return w.jsonRequest(t, http.MethodDelete, attachments+"/"+id, nil)
			},
		},
	)
}

// ansibleConfigDocument is an ansible.cfg, which is what an Ansible config stores.
func ansibleConfigDocument() map[string]any {
	return document("ansible-configs", map[string]any{
		"config-content": "[defaults]\nforks = 20\nhost_key_checking = False\ntimeout = 30\n\n[ssh_connection]\npipelining = True\n",
	})
}

// Write cases for the ansible.cfg an organization or a project gives its jobs. The seed sets
// none, so a delete first stores the one it removes.
func init() {
	registerWriteCases(
		writeCase{
			route: "PUT /api/v2/organizations/:name/ansible-config",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPut, w.path("/api/v2/organizations/:name/ansible-config"), ansibleConfigDocument())
			},
		},
		writeCase{
			route: "DELETE /api/v2/organizations/:name/ansible-config",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				config := w.path("/api/v2/organizations/:name/ansible-config")
				w.mustSend(t, w.jsonRequest(t, http.MethodPut, config, ansibleConfigDocument()))
				return w.jsonRequest(t, http.MethodDelete, config, nil)
			},
		},
		writeCase{
			route: "PUT /api/v2/projects/:id/ansible-config",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				return w.jsonRequest(t, http.MethodPut, w.path("/api/v2/projects/:id/ansible-config"), ansibleConfigDocument())
			},
		},
		writeCase{
			route: "DELETE /api/v2/projects/:id/ansible-config",
			prepare: func(t *testing.T, w *writeRun) *http.Request {
				config := w.path("/api/v2/projects/:id/ansible-config")
				w.mustSend(t, w.jsonRequest(t, http.MethodPut, config, ansibleConfigDocument()))
				return w.jsonRequest(t, http.MethodDelete, config, nil)
			},
		},
	)
}

// ansibleCallbackCaller is the seeded host calling the seeded template, which takes callbacks.
type ansibleCallbackCaller struct {
	w            *writeRun
	key, address string
}

// ansibleCallback turns the template's callbacks on and reads its key and the seeded host's address.
func ansibleCallback(t *testing.T, w *writeRun) ansibleCallbackCaller {
	t.Helper()
	enabled := w.mustSend(t, w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/ansible/job-templates/:id"),
		document("ansible-job-templates", map[string]any{"allow-callbacks": true})))
	data, _ := enabled["data"].(map[string]any)
	attrs, _ := data["attributes"].(map[string]any)
	key, _ := attrs["host-config-key"].(string)
	if key == "" {
		t.Fatalf("enabling callbacks returned no host-config-key: %v", enabled)
	}
	var address string
	if err := w.db.Raw("SELECT hostname FROM ansible_inventory_hosts WHERE id = ?", w.id("hosts")).Scan(&address).Error; err != nil || address == "" {
		t.Fatalf("read the seeded host's address: %v", err)
	}
	return ansibleCallbackCaller{w: w, key: key, address: address}
}

func (c ansibleCallbackCaller) json(t *testing.T) *http.Request {
	t.Helper()
	return c.unsigned(c.w.jsonRequest(t, http.MethodPost, c.target(), map[string]any{"host_config_key": c.key}))
}

func (c ansibleCallbackCaller) form() *http.Request {
	body := url.Values{"host_config_key": {c.key}}.Encode()
	return c.unsigned(c.w.rawRequest(http.MethodPost, c.target(), "application/x-www-form-urlencoded", []byte(body)))
}

func (c ansibleCallbackCaller) target() string {
	return c.w.path("/api/v2/ansible/job-templates/:id/callback")
}

// unsigned sends the request from the host's address and without a token.
func (c ansibleCallbackCaller) unsigned(req *http.Request) *http.Request {
	req.Header.Del("Authorization")
	req.RemoteAddr = c.address + ":49152"
	return req
}
