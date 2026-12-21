// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform

import (
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

func TestStateVersionContract_StockOpenTofuCannotCrossRecoveryFence(t *testing.T) {
	tofu, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("stock OpenTofu binary is required")
	}
	f := setupStateVersionContract(t)
	var org models.Organization
	if err := f.db.Joins("JOIN projects ON projects.organization_id = organizations.id").
		Where("projects.id = ?", f.workspace.ProjectID).Take(&org).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(f.workspace).Updates(map[string]any{"execution_mode": "local", "execution_overwritten": true}).Error; err != nil {
		t.Fatal(err)
	}
	const initialState = `{"version":4,"terraform_version":"1.0.0","serial":1,"lineage":"cli-fence-fixture","outputs":{},"resources":[]}`
	version := models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1}
	if err := f.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.store.Put(t.Context(), version.ObjectKey(), []byte(initialState)); err != nil {
		t.Fatal(err)
	}

	const fixtureToken = "synthetic-open-tofu-integration-fixture"
	api := func(db *gorm.DB) http.Handler {
		r := stateVersionContractRouter(db, f.store)
		r.GET("/organizations/:name", func(c *gin.Context) {
			if c.Param("name") != org.Name {
				c.Status(http.StatusNotFound)
				return
			}
			c.JSON(http.StatusOK, gin.H{"data": gin.H{"type": "organizations", "id": org.Name, "attributes": gin.H{"name": org.Name}}})
		})
		r.GET("/organizations/:name/entitlement-set", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"data": gin.H{"type": "entitlement-sets", "id": org.Name, "attributes": gin.H{"operations": false}}})
		})
		workspaces := repository.NewWorkspaceRepository(db)
		projects := repository.NewProjectRepository(db)
		organizations := repository.NewOrganizationRepository(db)
		teams := repository.NewTeamRepository(db)
		ws := &WorkspaceHandlerV2{
			db: db, workspaceRepo: workspaces, projectRepo: projects, orgRepo: organizations, teamRepo: teams,
			authService: auth.NewService(repository.NewUserRepository(db)), rbacService: rbac.NewServiceWithTeams(organizations, teams, projects),
			runRepo: repository.NewRunRepository(db),
		}
		r.GET("/organizations/:name/workspaces/:workspace_name", ws.GetByOrganizationAndName)
		r.GET("/workspaces/:id", ws.GetByID)
		r.POST("/workspaces/:id/actions/lock", ws.Lock)
		r.POST("/workspaces/:id/actions/unlock", ws.Unlock)
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tfe.v2":"/api/v2/","tfe.v2.1":"/api/v2/","tfe.v2.2":"/api/v2/"}`))
		})
		mux.Handle("/api/v2/", http.StripPrefix("/api/v2", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Header.Get("Authorization") != "Bearer "+fixtureToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			req.Header.Set("X-Test-User", f.owner.ID.String())
			r.ServeHTTP(w, req)
		})))
		return mux
	}

	direct := httptest.NewTLSServer(api(f.db.Session(&gorm.Session{NewDB: true})))
	defer direct.Close()
	upstream := httptest.NewServer(api(f.db.Session(&gorm.Session{NewDB: true})))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(upstreamURL)
		req.Out.Host = req.In.Host
		req.SetXForwarded()
	}})
	defer proxy.Close()

	makeClient := func(server *httptest.Server) (string, func(...string) (string, error)) {
		t.Helper()
		dir := t.TempDir()
		host := strings.TrimPrefix(server.URL, "https://")
		write := func(name string, data []byte) string {
			t.Helper()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		cert := write("fixture-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
		cli := write("fixture.tfrc", []byte(fmt.Sprintf("credentials %q { token = %q }\n", host, fixtureToken)))
		write("main.tf", []byte(fmt.Sprintf(`
terraform {
  backend "remote" {
    hostname = %q
    organization = %q
    workspaces { name = %q }
  }
}
resource "terraform_data" "fixture" {
  input = "provider must never reach apply during a recovery hold"
  provisioner "local-exec" { command = "touch provider-mutated" }
}
`, host, org.Name, f.workspace.Name)))
		return dir, func(args ...string) (string, error) {
			cmd := exec.CommandContext(t.Context(), tofu, args...) //nolint:gosec // stock OpenTofu path and arguments are fixed by the test
			cmd.Dir = dir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "SSL_CERT_FILE=" + cert,
				"TF_CLI_CONFIG_FILE=" + cli, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
			}
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
	}

	directDir, directCLI := makeClient(direct)
	proxyDir, proxyCLI := makeClient(proxy)
	for _, cli := range []func(...string) (string, error){directCLI, proxyCLI} {
		if out, err := cli("init", "-input=false", "-no-color"); err != nil {
			t.Fatalf("initialize stock client: %v\n%s", err, out)
		}
		if out, err := cli("state", "pull"); err != nil || !strings.Contains(out, "cli-fence-fixture") {
			t.Fatalf("read fixture state before recovery: %v\n%s", err, out)
		}
	}
	f.seedRecoveryHold(t)
	for _, test := range []struct {
		name string
		dir  string
		cli  func(...string) (string, error)
	}{
		{name: "direct", dir: directDir, cli: directCLI},
		{name: "TLS reverse proxy", dir: proxyDir, cli: proxyCLI},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, invocation := range []struct {
				args []string
				want string
			}{
				{[]string{"state", "pull"}, "conflict"},
				{[]string{"apply", "-no-color", "-input=false", "-auto-approve"}, "error acquiring the state lock"},
				{[]string{"apply", "-no-color", "-input=false", "-auto-approve", "-lock=false"}, "conflict"},
			} {
				out, err := test.cli(invocation.args...)
				if err == nil || !strings.Contains(strings.ToLower(out), invocation.want) || strings.Contains(out, "cli-fence-fixture") {
					t.Errorf("held %v: %v\n%s", invocation.args, err, out)
				}
			}
			if _, err := os.Stat(filepath.Join(test.dir, "provider-mutated")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("provider mutation marker must be absent: %v", err)
			}
		})
	}
}
