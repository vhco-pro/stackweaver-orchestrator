// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func TestRunSecretRecordDoesNotReachPublicResponses(t *testing.T) {
	auditDB := audittest.New(t)
	db, err := auditDB.Open(auditDB.CloneTemplate(), audittest.App)
	if err != nil {
		t.Fatal("opening the audited test database")
	}
	f := setupClaimRouteFixtureWith(t, setupAgentPrepFixtureWith(t, db))
	h := f.handler
	runID, _, worker := f.startCompletion(t, startRouteCases[2])
	var run models.Run
	if err := db.Omit("PlanOutput").Take(&run, "id = ?", runID).Error; err != nil {
		t.Fatal("reading the fixture run")
	}
	workspaces := repository.NewWorkspaceRepository(db)
	varRepo := repository.NewVariableRepository(db)
	sets := repository.NewVariableSetRepository(db)
	h.variableService = variable.NewServiceWithKeyring(varRepo, sets, workspaces, nil, h.cryptoService)

	newValue := func() string { return "fixture-" + uuid.NewString() }
	tfValue, envValue, setValue, overrideValue := newValue(), newValue(), newValue(), newValue()
	seal := func(value string) string {
		t.Helper()
		sealed, err := h.cryptoService.Encrypt(value)
		if err != nil {
			t.Fatal("sealing a variable fixture")
		}
		return sealed
	}
	for _, input := range []*models.Variable{
		{WorkspaceID: run.WorkspaceID, Category: "terraform", Key: "fixture_tf", Value: seal(tfValue), Sensitive: true, Encrypted: true},
		{WorkspaceID: run.WorkspaceID, Category: "env", Key: "TF_VAR_fixture_env", Value: seal(`["` + envValue + `"]`), Sensitive: true, Encrypted: true},
	} {
		if err := db.Create(input).Error; err != nil {
			t.Fatal("creating a sensitive input fixture")
		}
	}
	set := &models.VariableSet{OrganizationID: f.orgA, Name: "secret-record-set", Scope: "organization"}
	if err := sets.CreateWithRelations(set, []*models.VariableSetVariable{
		{Category: "terraform", Key: "fixture_set", Value: seal(setValue), Sensitive: true, Encrypted: true},
	}, []string{run.WorkspaceID}, nil); err != nil {
		t.Fatal("creating a sensitive variable set fixture")
	}
	override, err := repository.SealRunVariable(h.cryptoService, "fixture_override", `"`+overrideValue+`"`)
	if err != nil {
		t.Fatal("sealing the run override fixture")
	}
	override.RunID = runID
	if err := db.Create(&override).Error; err != nil {
		t.Fatal("creating the run override fixture")
	}

	identity := identityHandler(t, f.agentPrepFixture, true)
	h.SetOIDCServices(identity.azureOIDCRepo, identity.awsOIDCRepo, identity.gcpOIDCRepo, identity.vaultOIDCRepo, identity.oidcTokenService)
	h.registryHost = "registry.example.test"
	mirrorPassword, galaxyToken := newValue(), newValue()
	h.SetMirror(&runnercontract.Mirror{
		TofuReleasesURL: "https://operator:" + mirrorPassword + "@mirror.example.test",
		GalaxyServers: []runnercontract.GalaxyServer{
			{Name: "hub", URL: "https://galaxy.example.test", Token: galaxyToken},
		},
	})
	if err := db.Model(&models.Runner{}).Where("id = ?", f.runnerA1.ID).UpdateColumn("driver", runnercontract.DriverContainer).Error; err != nil {
		t.Fatal("isolating the fixture launcher")
	}
	broker := &brokerFixture{agentPrepFixture: f.agentPrepFixture, repo: repository.NewGitCredentialRepository(db), cipher: h.variableService}
	h.tokenMinter = &fakeMinter{allowed: map[string]bool{"acme/modules": true}}
	httpsValue, sshValue := newValue(), newValue()
	for _, source := range []struct{ kind, host, value string }{
		{models.GitCredentialKindHTTPSToken, "git.example.test", httpsValue},
		{models.GitCredentialKindSSHKey, "ssh.example.test", sshValue},
		{models.GitCredentialKindGitHubApp, "github.com", ""},
	} {
		credential := broker.credential(t, f.orgA, source.kind, source.host, "acme", source.value)
		if err := broker.repo.GrantWorkspaces(t.Context(), credential.ID, []string{run.WorkspaceID}); err != nil {
			t.Fatal("granting the fixture Git credential")
		}
	}

	orgs, projects, teams := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db)
	org, err := orgs.GetByID(f.orgA)
	if err != nil {
		t.Fatal("reading the fixture organization")
	}
	workspace, err := workspaces.GetByID(run.WorkspaceID)
	if err != nil {
		t.Fatal("reading the fixture workspace")
	}
	runs := repository.NewRunRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	permissions := rbac.NewServiceWithTeams(orgs, teams, projects)
	runHandler := terraform.NewRunHandlerV2(runs, workspaces, orgs, authService, h.storageClient, nil, nil, nil, nil,
		repository.NewRunPhaseStateRepository(db), permissions, nil, nil, h.cryptoService, repository.NewTaskStageRepository(db), nil, nil)
	workspaceHandler := terraform.NewWorkspaceHandlerV2(workspaces, projects, orgs, repository.NewVCSConnectionRepository(db), teams,
		repository.NewAgentPoolRepository(db), runs, authService, nil, permissions, nil, db)
	variableHandler := terraform.NewVariableHandlerV2(varRepo, workspaces, authService, permissions, h.variableService)
	variableHandler.SetRepositories(orgs, projects)
	public := gin.New()
	public.Use(testUserAuth())
	public.GET("/api/v2/runs/:id", runHandler.Get)
	public.GET("/api/v2/workspaces/:id", workspaceHandler.GetByID)
	public.PATCH("/api/v2/organizations/:name/workspaces/:workspace_name", workspaceHandler.Update)
	public.GET("/api/v2/workspaces/:id/vars", variableHandler.ListByWorkspace)
	owner := f.operatorOwner(t)
	group := f.router.Group("/api/v2/runner", middleware.RunnerAuth(repository.NewRunnerRepository(db), nil))
	group.GET("/jobs/:id/artifacts", middleware.JobData(), h.GetJobArtifacts)
	group.POST("/jobs/:id/git-credential", middleware.JobData(), h.GitCredential)

	var sql bytes.Buffer
	h.db = db.Session(&gorm.Session{Logger: gormlogger.New(log.New(&sql, "", 0), gormlogger.Config{LogLevel: gormlogger.Info})})
	publicBodies := make(map[string]string)
	var artifacts runnercontract.TofuArtifacts
	issued := []string{tfValue, envValue, setValue, overrideValue, httpsValue, sshValue}
	logs := captureStdout(t, func() {
		path := "/jobs/" + runID
		rec := f.do(t, worker.Token, http.MethodGet, path+"/artifacts", nil, map[string]string{runnercontract.ArtifactSequenceHeader: "1"})
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &artifacts) != nil || artifacts.Registry == nil || len(artifacts.Registry.Hosts) != 1 {
			t.Fatalf("reading artifact fixtures, status %d", rec.Code)
		}
		issued = append(issued, artifacts.Registry.Hosts[0].Token)
		for _, name := range []string{"ARM_OIDC_TOKEN", "AWS_WEB_IDENTITY_TOKEN", "GCP_OIDC_RAW_TOKEN", "VAULT_OIDC_RAW_TOKEN"} {
			issued = append(issued, artifacts.EnvironmentVars[name])
		}
		for _, req := range []runnercontract.GitCredentialRequest{
			{Protocol: "https", Host: "git.example.test", Path: "acme/modules"},
			{Protocol: "ssh", Host: "ssh.example.test", Path: "acme/modules"},
			{Protocol: "https", Host: "github.com", Path: "acme/modules"},
		} {
			rec := f.do(t, worker.Token, http.MethodPost, path+"/git-credential", req)
			var answer runnercontract.GitCredentialAnswer
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil {
				t.Fatalf("reading a broker fixture, status %d", rec.Code)
			}
			issued = append(issued, answer.Password+answer.PrivateKey)
		}

		workspacePath := "/api/v2/workspaces/" + run.WorkspaceID
		body := map[string]any{"data": map[string]any{
			"type": "workspaces", "id": run.WorkspaceID,
			"attributes": map[string]string{"description": "change for the audit fixture"},
		}}
		namedWorkspacePath := "/api/v2/organizations/" + org.Name + "/workspaces/" + workspace.Name
		rec = authzRequest(t, public, http.MethodPatch, namedWorkspacePath, owner, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("updating the workspace fixture, status %d", rec.Code)
		}
		publicBodies["workspace update"] = rec.Body.String()
		for name, path := range map[string]string{
			"run read": "/api/v2/runs/" + runID, "workspace read": workspacePath, "variable listing": workspacePath + "/vars",
		} {
			rec := authzRequest(t, public, http.MethodGet, path, owner, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("reading %s, status %d", name, rec.Code)
			}
			publicBodies[name] = rec.Body.String()
		}
	})
	entries, known, err := repository.ReadRunSecretRecord(t.Context(), db, h.cryptoService, f.orgA, runID, "plan")
	if err != nil || !known {
		t.Fatal("the fixture did not produce a known run record")
	}
	for _, value := range issued {
		if value == "" || !slices.ContainsFunc(entries, func(entry repository.JobSecretEntry) bool { return entry.Value == value }) {
			t.Fatal("the fixture did not exercise an expected secret source")
		}
	}

	var events []models.AuditLog
	if err := db.Where("organization_id = ?", f.orgA).Find(&events).Error; err != nil ||
		!slices.ContainsFunc(events, func(event models.AuditLog) bool {
			return event.ResourceRef != nil && *event.ResourceRef == run.WorkspaceID && event.Action == "update"
		}) {
		t.Fatal("the fixture did not produce a workspace audit event")
	}
	eventJSON, err := json.Marshal(events)
	if err != nil {
		t.Fatal("encoding the fixture audit events")
	}
	var row models.JobSecretRecord
	if err := db.Take(&row, "run_id = ? AND phase = 'plan'", runID).Error; err != nil || row.Entries == "" {
		t.Fatal("reading the sealed record fixture")
	}
	needles := []string{row.Entries, mirrorPassword, galaxyToken}
	for _, entry := range entries {
		if entry.Value != "" {
			needles = append(needles, entry.Value)
		}
	}
	publicBodies["audit events"] = string(eventJSON)
	publicBodies["application log"] = logs
	publicBodies["SQL log"] = sql.String()
	for source, body := range publicBodies {
		for _, needle := range needles {
			wire, _ := json.Marshal(needle)
			if strings.Contains(body, needle) || strings.Contains(body, string(wire[1:len(wire)-1])) {
				t.Errorf("%s contains a run secret or its sealed record", source)
				break
			}
		}
	}
}
