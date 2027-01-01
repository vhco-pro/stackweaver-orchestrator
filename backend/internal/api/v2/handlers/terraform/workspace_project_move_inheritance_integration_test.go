// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package terraform_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/oidc"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"gorm.io/gorm"
)

func TestWorkspaceProjectMoveInheritance(t *testing.T) {
	t.Setenv(settings.EnvAllowedRegistries, "registry.example.test")
	t.Setenv("DEV_INSECURE_KEY", "1")
	db, err := dbtest.Open(t, os.Getenv("TEST_DATABASE_URL"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	remove := func(row any) {
		t.Helper()
		t.Cleanup(func() {
			if err := db.Delete(row).Error; err != nil {
				t.Errorf("deleting %T: %v", row, err)
			}
		})
	}
	seed := func(row any) {
		t.Helper()
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("creating %T: %v", row, err)
		}
		remove(row)
	}

	suffix := uuid.NewString()[:8]
	org := &models.Organization{Name: "move-inheritance-" + suffix}
	owner := &models.User{Email: suffix + "@test.local", ZitadelSubject: suffix}
	seed(org)
	seed(owner)
	team := &models.Team{OrganizationID: org.ID, Name: models.TeamNameOwners}
	seed(team)
	seed(&models.OrganizationMember{OrganizationID: org.ID, UserID: owner.ID})
	seed(&models.TeamMember{TeamID: team.ID, UserID: owner.ID})
	seed(&models.AWSOIDCConfiguration{OrganizationID: org.ID, RoleARN: "arn:aws:iam::123456789012:role/move-test"})
	key, err := oidc.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	orgs, teams, projects := repository.NewOrganizationRepository(db), repository.NewTeamRepository(db), repository.NewProjectRepository(db)
	workspaces, runs, versions := repository.NewWorkspaceRepository(db), repository.NewRunRepository(db), repository.NewConfigurationVersionRepository(db)
	pools, connections, launchers := repository.NewAgentPoolRepository(db), repository.NewVCSConnectionRepository(db), repository.NewRunnerRepository(db)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), orgs, projects, teams)
	token := func(row *models.APIKey, plain string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		remove(row)
		return plain
	}
	ownerToken := token(keys.CreateUserToken(owner.ID, "move owner", nil))
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	permissions := rbac.NewServiceWithTeams(orgs, teams, projects)
	resolver := middleware.NewDBOrgResolver(db)
	encryptionKey := []byte("0123456789abcdef0123456789abcdef")
	keyring, err := crypto.NewCryptoService(encryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	variableService := variable.NewServiceWithKeyring(repository.NewVariableRepository(db), repository.NewVariableSetRepository(db), workspaces, nil, keyring)
	git := repository.NewGitCredentialRepository(db)
	type side struct {
		project    *models.Project
		pool       *models.AgentPool
		binding    *models.IdentityBinding
		image      *models.RunImage
		runner     *models.Runner
		token      string
		credential string
	}
	project := func(name, tofuVersion string, timeout int) side {
		t.Helper()
		pool := &models.AgentPool{OrganizationID: org.ID, Name: name, OrganizationScoped: true}
		seed(pool)
		binding := &models.IdentityBinding{
			OrganizationID: org.ID, AgentPoolID: pool.ID, Name: name,
			Mechanism: models.IdentityMechanismAzureWorkloadIdentity, ServiceAccount: name,
		}
		seed(binding)
		image := &models.RunImage{OrganizationID: org.ID, Name: name, Kind: models.RunImageKindTofu, Image: "registry.example.test/tofu:" + name}
		seed(image)
		p := &models.Project{
			OrganizationID: org.ID, Name: name, TofuVersion: tofuVersion, RunTimeout: timeout,
			DefaultExecutionMode: "agent", DefaultAgentPoolID: &pool.ID, SettingsOverwritten: true, IdentityBindingID: &binding.ID, TofuRunImageID: &image.ID,
		}
		seed(p)
		runner := &models.Runner{
			OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: name, Driver: runnercontract.DriverKubernetes,
			Status: models.RunnerStatusOnline, TofuVersion: tofuVersion, LastHeartbeatAt: new(time.Now()), Capabilities: models.RunnerLabels{runnercontract.CapabilityJobToken},
		}
		seed(runner)
		runnerToken := token(keys.CreateRunnerToken(owner.ID, runner.ID, org.ID, pool.ID, name))
		secret := name + "-test-credential"
		ciphertext, err := variableService.Encrypt(secret)
		if err != nil {
			t.Fatal(err)
		}
		credential := &models.GitCredential{
			OrganizationID: org.ID, Name: name, Kind: models.GitCredentialKindHTTPSToken,
			Host: "git.example.test", PathPrefix: name, Username: "git", EncryptedSecret: ciphertext,
		}
		if err := git.CreateWithGrants(t.Context(), credential, nil, []uuid.UUID{p.ID}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := git.Delete(context.WithoutCancel(t.Context()), org.ID, credential.ID); err != nil {
				t.Error(err)
			}
		})
		return side{project: p, pool: pool, binding: binding, image: image, runner: runner, token: runnerToken, credential: secret}
	}
	source := project("source", "1.9.0", 1800)
	destination := project("destination", "1.10.0", 5400)
	ws := &models.Workspace{ProjectID: source.project.ID, Name: "move-me"}
	seed(ws)
	cv := &models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}
	seed(cv)
	store := storagetest.NewMemory()
	if err := store.Put(t.Context(), cv.TarballKey(), []byte("test configuration")); err != nil {
		t.Fatal(err)
	}
	for i, place := range []side{source, destination} {
		set := &models.VariableSet{ProjectID: &place.project.ID, OrganizationID: org.ID, Name: place.project.Name, Priority: true}
		seed(set)
		seed(&models.VariableSetVariable{VariableSetID: set.ID, Key: "project_input", Value: place.project.Name})
		if i == 0 {
			seed(&models.VariableSetWorkspace{WorkspaceID: ws.ID, VariableSetID: set.ID})
		} else {
			seed(&models.VariableSetProject{ProjectID: place.project.ID, VariableSetID: set.ID})
		}
	}
	seed(&models.Variable{WorkspaceID: ws.ID, Key: "project_input", Value: "direct input"})
	t.Cleanup(func() {
		if err := db.Where("workspace_id = ?", ws.ID).Delete(&models.Run{}).Error; err != nil {
			t.Error(err)
		}
	})

	wsHandler := terraform.NewWorkspaceHandlerV2(workspaces, projects, orgs, connections, teams, pools, runs, authService, nil, permissions, nil, db)
	wsHandler.SetProjectMoveKeyring(keyring)
	runHandler := terraform.NewRunHandlerV2(runs, workspaces, orgs, authService, nil, versions, connections, nil, nil,
		repository.NewRunPhaseStateRepository(db), permissions, nil, nil, nil, repository.NewTaskStageRepository(db), nil, resolver)
	runnerHandler := handlers.NewRunnerAgentHandlerWithRepos(launchers, repository.NewRunnerJobExecutionRepository(db), pools, keys,
		repository.NewAnsibleJobRepository(db), nil, nil, nil, nil, nil, nil, keyring, variableService, store, db)
	runnerHandler.SetAllowedRegistries([]string{"registry.example.test"})
	runnerHandler.SetOIDCServices(nil, repository.NewAWSOIDCConfigurationRepository(db), nil, nil, oidc.NewTokenService(key, "https://stackweaver.example.test"))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	v2 := router.Group("/api/v2", middleware.AuthMiddleware(authService))
	api := v2.Group("", middleware.RBACLookupMemo(), middleware.OrgResolutionWall(resolver))
	api.PATCH("/workspaces/:id", wsHandler.UpdateByID)
	api.POST("/runs", runHandler.Create)
	runnerRoutes := v2.Group("/runner", middleware.RunnerAuth(launchers, nil))
	runnerRoutes.POST("/heartbeat", middleware.RequireRunnerToken(), runnerHandler.Heartbeat)
	runnerRoutes.POST("/jobs/:id/start", middleware.RequireRunnerToken(), runnerHandler.JobStart)
	runnerRoutes.POST("/jobs/:id/token", middleware.RequireRunnerToken(), runnerHandler.JobToken)
	runnerRoutes.GET("/jobs/:id/artifacts", middleware.JobData(), runnerHandler.GetJobArtifacts)
	runnerRoutes.POST("/jobs/:id/git-credential", middleware.JobData(), runnerHandler.GitCredential)

	request := func(token, method, path string, body any, status int, result any) {
		t.Helper()
		var raw []byte
		if body != nil {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequestWithContext(t.Context(), method, "/api/v2"+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s %s = %d, want %d", method, path, res.Code, status)
		}
		if result != nil {
			if err := json.Unmarshal(res.Body.Bytes(), result); err != nil {
				t.Fatalf("decoding %s: %v", path, err)
			}
		}
	}
	move := fmt.Sprintf(`{"data":{"type":"workspaces","relationships":{"project":{"data":{"type":"projects","id":%q}}}}}`, destination.project.ID)
	request(ownerToken, http.MethodPatch, "/workspaces/"+ws.ID, json.RawMessage(move), http.StatusOK, nil)
	plan := fmt.Sprintf(`{"data":{"type":"runs","attributes":{"plan-only":true},"relationships":{"workspace":{"data":{"type":"workspaces","id":%q}}}}}`, ws.ID)
	var created struct{ Data struct{ ID string } }
	request(ownerToken, http.MethodPost, "/runs", json.RawMessage(plan), http.StatusCreated, &created)
	runID := created.Data.ID
	for _, place := range []side{source, destination} {
		var heartbeat runnercontract.HeartbeatResponse
		request(place.token, http.MethodPost, "/runner/heartbeat", runnercontract.HeartbeatRequest{RunnerID: place.runner.ID.String(), AvailableCapacity: 1}, http.StatusOK, &heartbeat)
		if place.project == source.project {
			if len(heartbeat.PendingJobs) != 0 {
				t.Error("the source launcher received a job after the move")
			}
			continue
		}
		if len(heartbeat.PendingJobs) != 1 || heartbeat.PendingJobs[0].JobID != runID {
			t.Fatalf("destination launcher offers = %+v, want the new run", heartbeat.PendingJobs)
		}
	}
	path := "/runner/jobs/" + runID
	var claim struct {
		Meta runnercontract.JobStartResponse
	}
	request(destination.token, http.MethodPost, path+"/start", runnercontract.JobStartRequest{RunnerID: destination.runner.ID.String()}, http.StatusOK, &claim)
	var job runnercontract.JobToken
	request(destination.token, http.MethodPost, path+"/token", runnercontract.JobTokenRequest{
		Attempt: claim.Meta.Attempt, Phase: claim.Meta.Phase, RunType: claim.Meta.RunType,
	}, http.StatusOK, &job)
	row, err := keys.VerifyAPIKey(job.Token)
	if err != nil {
		t.Fatal(err)
	}
	remove(row)
	if job.TimeoutSeconds != destination.project.RunTimeout || job.Image == nil || job.Image.ID != destination.image.ID.String() ||
		job.Identity == nil || job.Identity.BindingID != destination.binding.ID.String() {
		t.Error("the job token did not carry the destination timeout, image and identity")
	}
	var placed models.Run
	if err := db.Take(&placed, "id = ?", runID).Error; err != nil {
		t.Fatal(err)
	}
	if placed.AgentPoolID == nil || *placed.AgentPoolID != destination.pool.ID || placed.RunnerID == nil || *placed.RunnerID != destination.runner.ID ||
		placed.Placement.IdentityBindingID == nil || *placed.Placement.IdentityBindingID != destination.binding.ID {
		t.Error("the claim did not record the destination pool, launcher and identity")
	}
	var artifacts handlers.AgentJobArtifacts
	request(job.Token, http.MethodGet, path+"/artifacts", nil, http.StatusOK, &artifacts)
	if artifacts.TofuVersion != destination.project.TofuVersion || artifacts.Variables["project_input"] != "destination" {
		t.Errorf("artifacts used engine %q and project input %q", artifacts.TofuVersion, artifacts.Variables["project_input"])
	}
	env := artifacts.EnvironmentVars
	if env["TF_PROJECT_NAME"] != "destination" || env["TF_PROJECT_ID"] != destination.project.ID.String() {
		t.Error("the platform variables did not name the destination project")
	}
	segments := strings.Split(env["AWS_WEB_IDENTITY_TOKEN"], ".")
	if len(segments) != 3 {
		t.Fatal("the plan did not receive an AWS identity token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	sub := fmt.Sprintf("organization:%s:project:destination:workspace:%s:run_phase:plan", org.Name, ws.Name)
	if claims["sub"] != sub || claims["terraform_project_name"] != "destination" || claims["stackweaver_project_id"] != destination.project.ID.String() {
		t.Error("the identity token did not name the destination project")
	}

	var answer runnercontract.GitCredentialAnswer
	request(job.Token, http.MethodPost, path+"/git-credential", runnercontract.GitCredentialRequest{
		Protocol: "https", Host: "git.example.test", Path: "source/modules",
	}, http.StatusNotFound, &answer)
	if answer.Reason != runnercontract.GitCredentialNoGrant {
		t.Error("the broker did not refuse the source project's credential grant")
	}
	request(job.Token, http.MethodPost, path+"/git-credential", runnercontract.GitCredentialRequest{
		Protocol: "https", Host: "git.example.test", Path: "destination/modules",
	}, http.StatusOK, &answer)
	if answer.Name != "destination" || answer.Password != destination.credential {
		t.Error("the broker did not return the destination project's credential")
	}
	var attached int64
	if err := db.Model(&models.VariableSetWorkspace{}).Where("workspace_id = ?", ws.ID).Count(&attached).Error; err != nil || attached != 0 {
		t.Errorf("source variable set attachments = %d, want zero: %v", attached, err)
	}
}
