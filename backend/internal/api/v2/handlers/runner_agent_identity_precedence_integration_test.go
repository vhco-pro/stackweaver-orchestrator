// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Which identity a job's artifacts carry when more than one is configured: the binding the attempt
// was admitted with and the workspace's own variables win over the organization's registration.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is row-scoped.

//go:build integration

package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
)

var platformIdentityVars = map[string][]string{
	cloudAzure: {"ARM_CLIENT_ID", "ARM_OIDC_TOKEN", "AZURE_FEDERATED_TOKEN", "AZURE_CLIENT_ID"},
	cloudAWS:   {"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN"},
	cloudGCP:   {"GCP_OIDC_RAW_TOKEN", "GCP_OIDC_SERVICE_ACCOUNT_EMAIL"},
	cloudVault: {"VAULT_OIDC_RAW_TOKEN", "VAULT_OIDC_ADDRESS"},
}

// anchor is a variable each cloud's platform identity sets on both engines.
var anchor = map[string]string{cloudAzure: "ARM_OIDC_TOKEN", cloudAWS: "AWS_WEB_IDENTITY_TOKEN", cloudGCP: "GCP_OIDC_RAW_TOKEN", cloudVault: "VAULT_OIDC_RAW_TOKEN"}

func assertOnlyCloudLeftOut(t *testing.T, env map[string]any, leftOut string) {
	t.Helper()
	for cloud, name := range anchor {
		_, present := env[name]
		if cloud != leftOut && !present {
			t.Errorf("the artifacts lack %s: only %s is bound", name, leftOut)
		}
	}
	for _, name := range platformIdentityVars[leftOut] {
		if _, present := env[name]; present {
			t.Errorf("the artifacts carry %s, which replaces the binding's identity", name)
		}
	}
}

func TestRunnerIdentity_ARecordedBindingIsNotReplaced(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	for mechanism, cloud := range map[string]string{
		models.IdentityMechanismAWSIRSA:               cloudAWS,
		models.IdentityMechanismAWSPodIdentity:        cloudAWS,
		models.IdentityMechanismAzureWorkloadIdentity: cloudAzure,
		models.IdentityMechanismGCPWorkloadIdentity:   cloudGCP,
	} {
		bindingID := uuid.New()
		placement := models.JobPlacement{IdentityAttempt: 1, Identity: &models.PlacementIdentity{BindingID: &bindingID, Mechanism: mechanism, ServiceAccount: "sw-bound"}}
		t.Run("run/"+mechanism, func(t *testing.T) {
			run := f.seedRun(t, f.runnerA1)
			run.Placement = placement
			if err := f.db.Save(run).Error; err != nil {
				t.Fatal(err)
			}
			env, _ := getRunArtifacts(t, r, run.ID)["environment_vars"].(map[string]any)
			assertOnlyCloudLeftOut(t, env, cloud)
		})
		t.Run("job/"+mechanism, func(t *testing.T) {
			job := pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, Name: "bound", Attempt: 1})
			job.Placement = placement
			job = f.seedJobRow(t, job)
			env, _ := getArtifacts(t, r, job.ID)["environment_vars"].(map[string]any)
			assertOnlyCloudLeftOut(t, env, cloud)
		})
	}
}

func getRunArtifacts(t *testing.T, r *gin.Engine, runID string) map[string]any {
	t.Helper()
	rec := runnerGet(t, r, "a1", "/api/v2/runner/jobs/"+runID+"/artifacts")
	if rec.Code != http.StatusOK {
		t.Fatalf("artifacts = %d: %s", rec.Code, rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// The token a job holds outlives the job's own timeout.
func TestRunnerIdentity_TokensOutliveTheJobTimeout(t *testing.T) {
	f := setupAgentPrepFixture(t)
	r := identityRouter(t, f, true)
	pb := f.seedPlaybook(t, playbookSpec{noVCS: true})
	const timeout = 4 * time.Hour

	run := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", run.WorkspaceID).Update("run_timeout", int(timeout.Seconds())).Error; err != nil {
		t.Fatal(err)
	}
	job := f.seedJobRow(t, pendingOnPool(f, models.AnsibleJob{PlaybookID: &pb.ID, Name: "long", TimeoutSeconds: int(timeout.Seconds())}))
	for kind, doc := range map[string]map[string]any{"run": getRunArtifacts(t, r, run.ID), "job": getArtifacts(t, r, job.ID)} {
		env, _ := doc["environment_vars"].(map[string]any)
		for _, name := range anchor {
			token, _ := env[name].(string)
			if got := tokenLife(t, token); got < timeout {
				t.Errorf("%s: %s lives %s, want at least the %s timeout", kind, name, got, timeout)
			}
		}
	}
}

func tokenLife(t *testing.T, token string) time.Duration {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct{ Iat, Exp int64 }
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return time.Duration(claims.Exp-claims.Iat) * time.Second
}

// identityEnv is the environment a run of f's organization gets when its workspace sets vars.
func identityEnv(t *testing.T, f *agentPrepFixture, h *RunnerAgentHandler, vars map[string]string) map[string]string {
	t.Helper()
	seeded := f.seedRun(t, f.runnerA1)
	var run models.Run
	if err := f.db.Preload("Workspace.Project.Organization").First(&run, "id = ?", seeded.ID).Error; err != nil {
		t.Fatal(err)
	}
	env, _, err := h.tofuWorkloadIdentityEnv(&run, vars, nil)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestRunnerIdentity_WorkspaceVariablesWin(t *testing.T) {
	f := setupAgentPrepFixture(t)
	h := identityHandler(t, f, true)

	t.Run("another role, client and subscription with the run's own token", func(t *testing.T) {
		own := map[string]string{"AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/own", "ARM_CLIENT_ID": "own-client", "ARM_SUBSCRIPTION_ID": "own-subscription"}
		env := identityEnv(t, f, h, map[string]string{"AWS_ROLE_ARN": own["AWS_ROLE_ARN"], "ARM_CLIENT_ID": own["ARM_CLIENT_ID"], "ARM_SUBSCRIPTION_ID": own["ARM_SUBSCRIPTION_ID"]})
		for name, want := range own {
			if env[name] != want {
				t.Errorf("%s = %q, want the workspace's %q", name, env[name], want)
			}
		}
		if env["AWS_WEB_IDENTITY_TOKEN"] == "" || env["ARM_OIDC_TOKEN"] == "" || env["ARM_TENANT_ID"] != "tenant" {
			t.Error("the run lost the platform's token or tenant beside its own role and client")
		}
	})
	t.Run("a client ID file with the run's own token", func(t *testing.T) {
		const path = "workspace-client-id.txt"
		env := identityEnv(t, f, h, map[string]string{"ARM_CLIENT_ID_FILE_PATH": path})
		if id, present := env["ARM_CLIENT_ID"]; present {
			t.Errorf("the run also carries organization client ID %q beside the workspace's file", id)
		}
		if env["ARM_CLIENT_ID_FILE_PATH"] != path || env["ARM_OIDC_TOKEN"] == "" || env["ARM_TENANT_ID"] != "tenant" {
			t.Error("the run lost the client ID file, platform token or tenant")
		}
	})
	for _, tt := range []struct {
		name string
		own  map[string]string
		gone string
	}{
		{"a service principal secret", map[string]string{"ARM_CLIENT_ID": "sp", "ARM_CLIENT_SECRET": "placeholder"}, "ARM_USE_OIDC"},
		{"a Google key", map[string]string{"GOOGLE_CREDENTIALS": "{}"}, "GCP_OIDC_RAW_TOKEN"},
		{"a Vault token", map[string]string{"VAULT_TOKEN": "placeholder"}, "VAULT_OIDC_RAW_TOKEN"},
		{"another Vault namespace", map[string]string{"VAULT_NAMESPACE": "other"}, "VAULT_OIDC_RAW_TOKEN"},
		{"another Vault", map[string]string{"VAULT_ADDR": "https://other.example.test"}, "VAULT_OIDC_RAW_TOKEN"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := identityEnv(t, f, h, tt.own)
			if _, present := env[tt.gone]; present {
				t.Errorf("the run also carries %s beside its own credential", tt.gone)
			}
			if env["AWS_WEB_IDENTITY_TOKEN"] == "" {
				t.Error("the other clouds' identities were left out too")
			}
		})
	}
	t.Run("the registered Vault named by the workspace", func(t *testing.T) {
		if env := identityEnv(t, f, h, map[string]string{"VAULT_ADDR": "https://vault.example.test:8200/"}); env["VAULT_OIDC_RAW_TOKEN"] == "" {
			t.Error("naming the registered Vault left out its login")
		}
	})
}

// The launcher enforces the timeout it was given with the job token. Shortening the workspace's
// timeout afterwards does not end the identity of the run that is already under way.
func TestRunnerIdentity_ALaterTimeoutEditDoesNotShortenTheToken(t *testing.T) {
	f := setupAgentPrepFixture(t)
	h := identityHandler(t, f, true)
	seeded := f.seedRun(t, f.runnerA1)
	if err := f.db.Model(&models.Workspace{}).Where("id = ?", seeded.WorkspaceID).Update("run_timeout", 60).Error; err != nil {
		t.Fatal(err)
	}
	var run models.Run
	if err := f.db.Preload("Workspace.Project.Organization").First(&run, "id = ?", seeded.ID).Error; err != nil {
		t.Fatal(err)
	}
	admitted := time.Now().Add(4*time.Hour + apikey.JobTokenGrace)
	env, _, err := h.tofuWorkloadIdentityEnv(&run, nil, &admitted)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenLife(t, env["AWS_WEB_IDENTITY_TOKEN"]); got < 4*time.Hour {
		t.Errorf("the token lives %s, want it to outlive the 4h the launcher allows", got)
	}
}

// An apply under mutation protection does not run with the pod's identity, so one with a binding is
// refused instead of running with other credentials.
func TestRunnerIdentity_AGuardedApplyRefusesABinding(t *testing.T) {
	id := uuid.New()
	bound := &models.Run{Attempt: 1, Placement: models.JobPlacement{IdentityAttempt: 1, Identity: &models.PlacementIdentity{BindingID: &id, Name: "prod", Mechanism: models.IdentityMechanismAWSIRSA}}}
	if _, err := (&RunnerAgentHandler{}).mutationEnvironment(t.Context(), bound, nil); err == nil || !strings.Contains(err.Error(), `"prod"`) {
		t.Errorf("error = %v, want a refusal naming the binding", err)
	}
	if _, err := (&RunnerAgentHandler{}).mutationEnvironment(t.Context(), &models.Run{Attempt: 1}, nil); err != nil {
		t.Errorf("an apply without a binding was refused: %v", err)
	}
}
